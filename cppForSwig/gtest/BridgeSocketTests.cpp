////////////////////////////////////////////////////////////////////////////////
//                                                                            //
//  Copyright (C) 2025-2026, goatpig                                          //
//  Distributed under the MIT license                                         //
//  See LICENSE-MIT or https://opensource.org/licenses/MIT                    //
//                                                                            //
////////////////////////////////////////////////////////////////////////////////

#ifndef _WIN32
   #include <arpa/inet.h>
   #include <poll.h>
   #include <signal.h>
   #include <spawn.h>
   #include <sys/socket.h>
   #include <sys/wait.h>
   #include <unistd.h>
#endif

#include "BridgeTestUtils.h"

////////////////////////////////////////////////////////////////////////////////
// BridgeSocketTests
class BridgeSocketTests : public ::testing::Test
{
protected:
   void SetUp() override
   {
      std::srand(std::time({}));
      homedir = std::filesystem::path("./fakehomedir");
      FileUtils::removeDirectory(homedir);
      std::filesystem::create_directory(homedir);

      serverStore_ = std::make_unique<NetworkPeers::ServerStore>(
         Cryptography::ECDSA::createNewPrivateKey());
      auto serverKey = serverStore_->getOwnPublicKey();

      Config::reset();
      Config::parseArgs({
         std::format("--uiPubKey={}", serverKey.toHexStr()),
         "--offline",
         "--datadir=./fakehomedir" },
         Config::ProcessType::Bridge);
   }

   void TearDown() override
   {
      Config::reset();
   }

   ////////
   class BridgeTestServerSocket : public Network::PersistentSocket
   {
   public:
      std::shared_ptr<Bridge::CppBridgeSocket> bridgeClientSock;

   public:
      BridgeTestServerSocket(Network::AcceptStruct acceptStruct,
         std::shared_ptr<Bridge::CppBridgeSocket> sockPtr) :
         PersistentSocket{acceptStruct.sockfd_, "ye_olde_test_server"},
         bridgeClientSock{sockPtr}
      {}

      SocketType type() const override
      {
         return SocketType::CppBridge;
      }

      void pushPayload(
         std::unique_ptr<Network::Socket_WritePayload> writePayload,
         std::shared_ptr<Network::Socket_ReadPayload>) override
      {
         std::vector<uint8_t> data;
         writePayload->serialize(data);
         queuePayloadForWrite(data);
      }
   };

   class RawBridgePayload : public Network::Socket_WritePayload
   {
      std::vector<uint8_t> data;

   public:
      RawBridgePayload(BinaryData bd) :
         Network::Socket_WritePayload{},
         data{std::move(bd.release())}
      {}

      void serialize(std::vector<uint8_t>& output) override
      {
         output = std::move(data);
      }

      std::string serializeToText() override
      {
         throw std::runtime_error("cannot serialize to text");
      }

      size_t getSerializedSize() const override
      {
         return data.size();
      }
   };

   ////////
   void injectClientKey(Network::port_t port)
   {
      SecureBinaryData clientKey(33);
      std::fstream file(homedir / "client_cookie",
         std::ios::in | std::ios::binary);
      file.read(clientKey.getCharPtr(), clientKey.getSize());

      NetworkPeers::PeerKey clientPeer{
         clientKey.getRef(), NetworkPeers::PeerType::Client};
      serverStore_->addPeer(clientPeer, {std::format("127.0.0.1:{}", port)}, {});
   }

protected:
   std::unique_ptr<NetworkPeers::ServerStore> serverStore_;
   std::filesystem::path homedir;
};

TEST_F(BridgeSocketTests, EstablishConnection)
{
   //setup & start the listen server
   Network::port_t port = (uint16_t)rand() % 10000 + 50000;
   std::promise<Network::AcceptStruct> acceptProm;
   auto fut = acceptProm.get_future();
   auto listenLbd = [port](std::promise<Network::AcceptStruct> prom) {
      Network::SimpleSocket listenSocket{"127.0.0.1", port, "listen_socket"};
      listenSocket.listen(
         [&prom](Network::AcceptStruct accStruct)->bool {
            prom.set_value(std::move(accStruct));
            return false;
         });
   };
   auto listenThr = std::thread(listenLbd, std::move(acceptProm));

   //wait on listen thread to start then connect
   std::this_thread::sleep_for(1s);
   auto client = std::make_shared<Bridge::CppBridgeSocket>("127.0.0.1", port);
   ASSERT_TRUE(client->connectToRemote());
   auto acceptStruct = fut.get();
   listenThr.join();

   //client should have written out its pubkey now
   injectClientKey(port);

   //we have a socket for the server side, now run it
   ASSERT_NE(acceptStruct.sockfd_, SOCK_MAX);
   BridgeTestServerSocket server{acceptStruct, client};
   ASSERT_TRUE(server.connectToRemote());

   /*
   Run bridge socket getPayload in its own thread, it will block until after
   the AEAD handshake is done and the first actual payload is delivered.
   */
   std::promise<BinaryData> firstPacketProm;
   auto firstPacketFut = firstPacketProm.get_future();
   auto readUntilFirstPacketThr = std::thread(
      [&client](std::promise<BinaryData> prom)
      {
         auto firstPacket = client->getPayload();
         prom.set_value(std::move(firstPacket));
      }, std::move(firstPacketProm)
   );

   /* some helpers */

   //server side BIP151 session
   BIP151Connection serverBIP15xSession{serverStore_->getView(), false};

   //server side decryption helper
   auto decryptByServer = [&serverBIP15xSession]
   (const std::vector<uint8_t>& cipherText, size_t expectedSize,
      ArmoryAEAD::BIP151_PayloadType expectedPayloadType)->BinaryData
   {
      if (cipherText.size() !=
         expectedSize + POLY1305MACLEN + AUTHASSOCDATAFIELDLEN) {
         return {};
      }

      BinaryData clearText;
      auto decrLen = serverBIP15xSession.decryptPacket(
         BinaryDataRef::fromVector(cipherText, POLY1305MACLEN + AUTHASSOCDATAFIELDLEN),
         clearText);
      if (decrLen != expectedSize) {
         return {};
      }

      clearText.resize(decrLen + AUTHASSOCDATAFIELDLEN);
      if (serverBIP15xSession.decryptPacket(
         BinaryDataRef::fromVector(cipherText),
         clearText) != 0) {
         return {};
      }
      if (clearText[4] != (uint8_t)expectedPayloadType) {
         return {};
      }

      //return the cleartext stripped of the size header and the
      //packet type prefix
      return clearText.getSliceCopy(5, clearText.getSize() - 5);
   };

   //server side encryption helper
   auto encryptByServer = [&serverBIP15xSession]
   (const BinaryData& clearText,
      ArmoryAEAD::BIP151_PayloadType pType)->BinaryData
   {
      uint32_t packetLen = clearText.getSize() + 1;

      //prepare ciphertext target
      BinaryData target;
      target.resize(packetLen + POLY1305MACLEN + AUTHASSOCDATAFIELDLEN);

      //set packet size
      std::memcpy(target.getPtr(), &packetLen, sizeof(uint32_t));

      //payload type
      target[4] = (uint8_t)pType;

      //copy the data
      std::memcpy(target.getPtr() + 5, clearText.getPtr(), clearText.getSize());

      //encrypt
      serverBIP15xSession.assemblePacket(
         target.getSliceRef(0, packetLen + AUTHASSOCDATAFIELDLEN),
         target.getPtr(), target.getSize());
      return target;
   };

   //server write function
   auto serverWriteCb = [&server, &encryptByServer]
   (const BinaryData& data, ArmoryAEAD::BIP151_PayloadType pType, bool encrypt) {
      std::unique_ptr<RawBridgePayload> payload;
      if (encrypt) {
         auto cipherText = encryptByServer(data, pType);
         payload = std::make_unique<RawBridgePayload>(std::move(cipherText));
      } else {
         BinaryWriter bw(data.getSize() + 1);
         bw.put_uint8_t((uint8_t)pType);
         bw.put_BinaryData(data);
         payload = std::make_unique<RawBridgePayload>(bw.getData());
      }
      server.pushPayload(std::move(payload), nullptr);
   };

   //empty server write function, for those payload that shouldn't reply
   int timesServerShouldNotHaveReplied = 0;
   auto noReplyServerWriteCb = [&timesServerShouldNotHaveReplied]
   (const BinaryData&, ArmoryAEAD::BIP151_PayloadType, bool) {
      ++timesServerShouldNotHaveReplied;
      return;
   };

   /* drive the server side AEAD handshake */

   //1. server sends start
   {
      ASSERT_EQ(ArmoryAEAD::BIP15x_Handshake::serverSideHandshake(
         &serverBIP15xSession, ArmoryAEAD::BIP151_PayloadType::Start,
         {}, serverWriteCb),
         ArmoryAEAD::HandshakeState::StepSuccessful
      );
   }

   //2. expect encAck
   //NOTE: encAck and encInit are sent back to back from the same path,
   //chances are they show up as a single packet
   auto encAckReply = server.getPacket();
   {
      ASSERT_GE(encAckReply.size(), 34);
      ASSERT_EQ(encAckReply[0], (uint8_t)ArmoryAEAD::BIP151_PayloadType::EncAck);
      BinaryDataRef encAckBdr{encAckReply.data() + 1, 33};

      //server should not have to reply to this payload
      ASSERT_EQ(ArmoryAEAD::BIP15x_Handshake::serverSideHandshake(
         &serverBIP15xSession, ArmoryAEAD::BIP151_PayloadType::EncAck,
         encAckBdr, noReplyServerWriteCb),
         ArmoryAEAD::HandshakeState::StepSuccessful
      );
      ASSERT_EQ(timesServerShouldNotHaveReplied, 0);
   }

   //3. expect encInit
   {
      std::vector<uint8_t> encInitReply;
      if (encAckReply.size() > 34) {
         encInitReply = std::vector<uint8_t>{encAckReply.begin() + 34, encAckReply.end()};
      } else {
         encInitReply = server.getPacket();
      }
      ASSERT_EQ(encInitReply.size(), 35);
      ASSERT_EQ(encInitReply[0], (uint8_t)ArmoryAEAD::BIP151_PayloadType::EncInit);
      BinaryDataRef encInitBdr{encInitReply.data() + 1, encInitReply.size() - 1};
      ASSERT_EQ(ArmoryAEAD::BIP15x_Handshake::serverSideHandshake(
         &serverBIP15xSession, ArmoryAEAD::BIP151_PayloadType::EncInit,
         encInitBdr, serverWriteCb),
         ArmoryAEAD::HandshakeState::StepSuccessful
      );
   }

   /* channel should be encrytped from now on */
   ASSERT_TRUE(serverBIP15xSession.connectionComplete());

   //4. expect auth challenge
   {
      auto authChallengeCipher = server.getPacket();
      auto authChallengeClear = decryptByServer(authChallengeCipher,
         33, ArmoryAEAD::BIP151_PayloadType::Challenge);

      //returned cleartext will be stripped of the size header and
      //the payload type prefix
      ASSERT_EQ(authChallengeClear.getSize(), 32);
      ASSERT_EQ(ArmoryAEAD::BIP15x_Handshake::serverSideHandshake(
         &serverBIP15xSession, ArmoryAEAD::BIP151_PayloadType::Challenge,
         authChallengeClear, serverWriteCb),
         ArmoryAEAD::HandshakeState::StepSuccessful
      );
   }

   //5. expect propose
   {
      auto proposeCipher = server.getPacket();
      auto proposeClear = decryptByServer(proposeCipher,
         33, ArmoryAEAD::BIP151_PayloadType::Propose);

      //returned cleartext will be stripped of the size header and
      //the payload type prefix
      ASSERT_EQ(proposeClear.getSize(), 32);
      ASSERT_EQ(ArmoryAEAD::BIP15x_Handshake::serverSideHandshake(
         &serverBIP15xSession, ArmoryAEAD::BIP151_PayloadType::Propose,
         proposeClear, serverWriteCb),
         ArmoryAEAD::HandshakeState::StepSuccessful
      );
   }

   //6. expect reply
   {
      auto replyCipher = server.getPacket();
      auto replyClear = decryptByServer(replyCipher,
         65, ArmoryAEAD::BIP151_PayloadType::Reply);

      //returned cleartext will be stripped of the size header and
      //the payload type prefix
      ASSERT_EQ(replyClear.getSize(), 64);

      //server should not have to reply to this payload
      ASSERT_EQ(ArmoryAEAD::BIP15x_Handshake::serverSideHandshake(
         &serverBIP15xSession, ArmoryAEAD::BIP151_PayloadType::Reply,
         replyClear, noReplyServerWriteCb),
         ArmoryAEAD::HandshakeState::Completed
      );
      ASSERT_EQ(timesServerShouldNotHaveReplied, 0);
   }

   //send a packet from server to end the client's getPayload loop
   auto serverSidePacket = BinaryData::fromString("hello world, from the server"sv);
   serverWriteCb(serverSidePacket, ArmoryAEAD::BIP151_PayloadType::SinglePacket, true);

   //grab the first packet down the queue
   auto deliveredPacket = firstPacketFut.get();
   EXPECT_EQ(deliveredPacket, serverSidePacket);
   readUntilFirstPacketThr.join();

   //feed it an encrypted packet in 2 parts, first part is <20 bytes
   auto lorem1 = BinaryData::fromString("Lorem ipsum dolor sit amet, consectetur adipiscing elit, sed do eiusmod tempor incididunt ut labore et dolore magna aliqua"sv);
   {
      //encrypt the data
      auto target = encryptByServer(lorem1,
         ArmoryAEAD::BIP151_PayloadType::SinglePacket);

      //split it
      auto payload1 = std::make_unique<RawBridgePayload>(
         std::move(target.getSliceCopy(0, 16)));
      auto payload2 = std::make_unique<RawBridgePayload>(
         std::move(target.getSliceCopy(16, target.getSize() - 16)));

      server.pushPayload(std::move(payload1), nullptr);
      std::this_thread::sleep_for(1s);
      server.pushPayload(std::move(payload2), nullptr);
   }
   auto lorem1FromClient = client->getPayload();
   EXPECT_EQ(lorem1, lorem1FromClient);

   //feed it an encrypted packet in 3 parts
   auto lorem2 = BinaryData::fromString("Ut enim ad minim veniam, quis nostrud exercitation ullamco laboris nisi ut aliquip ex ea commodo consequat."sv);
   {
      //encrypt the data
      auto target = encryptByServer(lorem2,
         ArmoryAEAD::BIP151_PayloadType::SinglePacket);

      auto payload1 = std::make_unique<RawBridgePayload>(
         std::move(target.getSliceCopy(0, 30)));
      auto payload2 = std::make_unique<RawBridgePayload>(
         std::move(target.getSliceCopy(30, 20)));
      auto payload3 = std::make_unique<RawBridgePayload>(
         std::move(target.getSliceCopy(50, target.getSize() - 50)));

      server.pushPayload(std::move(payload1), nullptr);
      std::this_thread::sleep_for(1s);
      server.pushPayload(std::move(payload2), nullptr);
      std::this_thread::sleep_for(1s);
      server.pushPayload(std::move(payload3), nullptr);
   }
   auto lorem2FromClient = client->getPayload();
   EXPECT_EQ(lorem2, lorem2FromClient);

   //feed it encrypted packets in 2 parts, the second part only carries the
   //last few bytes: the first part is long enough to read the packet length
   //but the packet is not complete yet
   auto lorem3 = BinaryData::fromString("Duis aute irure dolor in reprehenderit in voluptate velit esse cillum dolore eu fugiat nulla pariatur."sv);
   for (size_t tail : {1, 10, 16, 17, 36}) {
      auto target = encryptByServer(lorem3,
         ArmoryAEAD::BIP151_PayloadType::SinglePacket);

      auto payload1 = std::make_unique<RawBridgePayload>(
         std::move(target.getSliceCopy(0, target.getSize() - tail)));
      auto payload2 = std::make_unique<RawBridgePayload>(
         std::move(target.getSliceCopy(target.getSize() - tail, tail)));

      server.pushPayload(std::move(payload1), nullptr);
      std::this_thread::sleep_for(1s);
      server.pushPayload(std::move(payload2), nullptr);

      auto lorem3FromClient = client->getPayload();
      EXPECT_EQ(lorem3, lorem3FromClient) << "last " << tail << " bytes sent apart";
   }

   //cleanup
   client->shutdown();
   server.shutdown();
}

////////////////////////////////////////////////////////////////////////////////
// BridgeInstanceTests - one bridge per datadir
class BridgeInstanceTests : public ::testing::Test
{
protected:
   const std::filesystem::path dirA_{"./instancetestA"};
   const std::filesystem::path dirB_{"./instancetestB"};

   void SetUp() override
   {
      TearDown();
      FileUtils::createDirectory(dirA_);
      FileUtils::createDirectory(dirB_);
   }

   void TearDown() override
   {
      FileUtils::removeDirectory(dirA_);
      FileUtils::removeDirectory(dirB_);
   }
};

TEST_F(BridgeInstanceTests, DirLock)
{
   auto lock = std::make_unique<FileUtils::DirLock>(dirA_, 0ms);
   EXPECT_FALSE(lock->isTaken());

   //same folder, however it's spelled
   EXPECT_TRUE(FileUtils::DirLock(dirA_, 0ms).isTaken());
   EXPECT_TRUE(FileUtils::DirLock(
      std::filesystem::absolute(dirB_) / ".." / dirA_, 0ms).isTaken());

   //another folder
   EXPECT_FALSE(FileUtils::DirLock(dirB_, 0ms).isTaken());

   //a folder that can't be locked doesn't hold anybody back
   EXPECT_FALSE(FileUtils::DirLock(dirA_ / "missing", 0ms).isTaken());

   //let go while someone waits
   auto waiting = std::async(std::launch::async, [this]() {
      return FileUtils::DirLock(dirA_, 30s).isTaken();
   });
   EXPECT_EQ(waiting.wait_for(500ms), std::future_status::timeout);
   lock.reset();
   EXPECT_FALSE(waiting.get());
}

#ifndef _WIN32
TEST_F(BridgeInstanceTests, ChildOutlivesHolder)
{
   //the bridge starts ArmoryDB, which may still run when the bridge is gone
   auto lock = std::make_unique<FileUtils::DirLock>(dirA_, 0ms);
   pid_t pid = -1;
   char* argv[] = { (char*)"/bin/sleep", (char*)"30", nullptr };
   char* envp[] = { nullptr };
   ASSERT_EQ(posix_spawn(&pid, argv[0], nullptr, nullptr, argv, envp), 0);

   lock.reset();
   EXPECT_FALSE(FileUtils::DirLock(dirA_, 0ms).isTaken());
   kill(pid, SIGKILL);
   waitpid(pid, nullptr, 0);
}

TEST_F(BridgeInstanceTests, TwoProcesses)
{
   //next to this binary with cmake, one folder up with autotools
   auto binDir = fullBinPath.lexically_normal().parent_path();
   auto bridgePath = binDir / "CppBridge";
   if (!std::filesystem::exists(bridgePath)) {
      bridgePath = binDir.parent_path() / "CppBridge";
   }
   ASSERT_TRUE(std::filesystem::exists(bridgePath)) << "build CppBridge first";

   //stand in for the GUI: takes connections, never talks
   auto listenFd = socket(AF_INET, SOCK_STREAM, 0);
   sockaddr_in addr{};
   addr.sin_family = AF_INET;
   addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
   socklen_t addrLen = sizeof(addr);
   ASSERT_EQ(::bind(listenFd, (sockaddr*)&addr, addrLen), 0);
   ASSERT_EQ(getsockname(listenFd, (sockaddr*)&addr, &addrLen), 0);
   ASSERT_EQ(::listen(listenFd, 10), 0);

   auto start = [&](const std::filesystem::path& dir)->pid_t
   {
      auto bin = bridgePath.string();
      auto datadir = "--datadir=" + dir.string();
      auto port = std::format("BRIDGE_PORT={}", ntohs(addr.sin_port));
      auto key = "SERVER_PUBKEY=" + Cryptography::ECDSA::computePublicKey(
         Cryptography::ECDSA::createNewPrivateKey(), true).toHexStr();
      char* argv[] = { bin.data(), datadir.data(),
         (char*)"--regtest", (char*)"--offline", nullptr };
      char* envp[] = { port.data(), key.data(), nullptr };

      pid_t pid = -1;
      posix_spawn(&pid, argv[0], nullptr, nullptr, argv, envp);
      return pid;
   };

   //a bridge connects once it has the folder
   auto connects = [listenFd]()->bool
   {
      pollfd pfd{listenFd, POLLIN, 0};
      if (poll(&pfd, 1, 20000) != 1) {
         return false;
      }
      //left open, the bridge quits when its GUI is gone
      return accept(listenFd, nullptr, nullptr) != -1;
   };

   auto exitCode = [](pid_t pid)->int
   {
      int status = 0;
      for (unsigned i=0; i<200; i++) {
         if (waitpid(pid, &status, WNOHANG) == pid) {
            return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
         }
         std::this_thread::sleep_for(100ms);
      }
      kill(pid, SIGKILL);
      waitpid(pid, &status, 0);
      return -1;
   };

   auto first = start(dirA_);
   ASSERT_NE(first, -1);
   ASSERT_TRUE(connects());

   //a second one on the same folder quits and leaves the first one's files be
   auto cookiePath = dirA_ / "client_cookie";
   auto cookie = std::filesystem::last_write_time(cookiePath);
   auto second = start(dirA_);
   ASSERT_NE(second, -1);
   EXPECT_EQ(exitCode(second), 17);
   EXPECT_EQ(std::filesystem::last_write_time(cookiePath), cookie);

   //another folder is fine
   auto other = start(dirB_);
   ASSERT_NE(other, -1);
   EXPECT_TRUE(connects());

   //the lock goes with the process, however it ends. The new bridge is
   //already waiting when that happens.
   auto third = start(dirA_);
   ASSERT_NE(third, -1);
   std::this_thread::sleep_for(500ms);
   kill(first, SIGKILL);
   exitCode(first);
   EXPECT_TRUE(connects());

   for (auto pid : {other, third}) {
      kill(pid, SIGKILL);
      exitCode(pid);
   }
   close(listenFd);
}
#endif
