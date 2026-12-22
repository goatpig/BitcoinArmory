////////////////////////////////////////////////////////////////////////////////
//                                                                            //
//  Copyright (C) 2016-2025, goatpig                                          //
//  Distributed under the MIT license                                         //
//  See LICENSE-MIT or https://opensource.org/licenses/MIT                    //
//                                                                            //
////////////////////////////////////////////////////////////////////////////////

#include <cstring>

#include "ArmoryConfig.h"
#include <Network/SocketObject.h>
#include <Node/BitcoinP2P.h>
#include <Node/RPC.h>

#include "ArmoryErrors.h"
#include "FileUtils.h"
#include "Cryptography.h"
#include "BitcoinSettings.h"

#include "gtest/MockedNode.h"

#include <algorithm>
#include <string_view>
#include <charconv>

using namespace std::literals::string_view_literals;
using namespace Armory;
using namespace Armory::Config;

////////////////////////////////////////////////////////////////////////////////
#define DEFAULT_DBDIR_SUFFIX "databases"

#if defined(_WIN32)
#define MAINNET_DEFAULT_DATADIR "Armory"
#define TESTNET_DEFAULT_DATADIR "Armory/testnet3"
#define REGTEST_DEFAULT_DATADIR "Armory/regtest"
#define TESTNET4_DEFAULT_DATADIR "Armory/testnet4"
#define SIGNET_DEFAULT_DATADIR "Armory/signet"

#define MAINNET_DEFAULT_BLOCKPATH "Bitcoin/blocks"
#define TESTNET_DEFAULT_BLOCKPATH "Bitcoin/testnet3/blocks"
#define REGTEST_DEFAULT_BLOCKPATH "Bitcoin/regtest/blocks"
#define TESTNET4_DEFAULT_BLOCKPATH "Bitcoin/testnet4/blocks"
#define SIGNET_DEFAULT_BLOCKPATH "Bitcoin/signet/blocks"

#elif defined(__APPLE__)
#define MAINNET_DEFAULT_DATADIR "Library/Application Support/Armory"
#define TESTNET_DEFAULT_DATADIR "Library/Application Support/Armory/testnet3"
#define REGTEST_DEFAULT_DATADIR "Library/Application Support/Armory/regtest"
#define TESTNET4_DEFAULT_DATADIR "Library/Application Support/Armory/testnet4"
#define SIGNET_DEFAULT_DATADIR "Library/Application Support/Armory/signet"

#define MAINNET_DEFAULT_BLOCKPATH "Library/Application Support/Bitcoin/blocks"
#define TESTNET_DEFAULT_BLOCKPATH "Library/Application Support/Bitcoin/testnet3/blocks"
#define REGTEST_DEFAULT_BLOCKPATH "Library/Application Support/Bitcoin/regtest/blocks"
#define TESTNET4_DEFAULT_BLOCKPATH "Library/Application Support/Bitcoin/testnet4/blocks"
#define SIGNET_DEFAULT_BLOCKPATH "Library/Application Support/Bitcoin/signet/blocks"

#else
#define MAINNET_DEFAULT_DATADIR ".armory"
#define TESTNET_DEFAULT_DATADIR ".armory/testnet3"
#define REGTEST_DEFAULT_DATADIR ".armory/regtest"
#define TESTNET4_DEFAULT_DATADIR ".armory/testnet4"
#define SIGNET_DEFAULT_DATADIR ".armory/signet"

#define MAINNET_DEFAULT_BLOCKPATH ".bitcoin/blocks"
#define TESTNET_DEFAULT_BLOCKPATH ".bitcoin/testnet3/blocks"
#define REGTEST_DEFAULT_BLOCKPATH ".bitcoin/regtest/blocks"
#define TESTNET4_DEFAULT_BLOCKPATH ".bitcoin/testnet4/blocks"
#define SIGNET_DEFAULT_BLOCKPATH ".bitcoin/signet/blocks"

#endif

////////////////////////////////////////////////////////////////////////////////
void Armory::Config::printHelp()
{
  static std::string_view helpMsg = R"(
--help                     print help message and exit
--testnet                  run db against testnet3 bitcoin network
--testnet4                 run db against testnet4 bitcoin network
--signet                   run db against the default signet network
--regtest                  run db against regression test network
--rescan                   delete all processed history data and rescan
                           blockchain from the first block
--rebuild                  delete all DB data and build and scan from scratch
--datadir                  path to the operation folder
--dbdir                    path to folder containing the database files.
                           If empty, a new db will be created there
--satoshi-datadir          path to blockchain data folder (blkXXXXX.dat files)
--ram-usage                defines the ram use during scan operations.
                           1 level averages 128MB of ram (without accounting the
                           base amount, ~400MB). Defaults at 50.
                           Can't be lower than 1.
                           Can be changed in between processes
--thread-count             defines how many processing threads can be used during
                           db builds and scans. Defaults to maximum available CPU
                           threads. Can't be lower than 1. Can be changed in
                           between processes
--zcthread-count           defines the maximum number on threads the zc parser
                           can create for processing incoming transcations from
                           the network node
--rewind-blocks            sets an amount of blocks to rescan from the top on
                           restart. Defaults at 100.
--db-type                  sets the db type:
                           DB_BARE:  tracks wallet history only. Smallest DB.
                           Default since 0.97.
                           DB_FULL:  tracks wallet history and resolves all
                              relevant tx hashes. ~50GB DB at the time
                              of 0.97 release.
                           DB_SUPER: tracks all blockchain history.
                              XXL DB (100GB+).
                           db type cannot be changed in between processes.
                           Once a db has been built with a certain type, it will
                           always function according to that type.
                           Specifying another type will do nothing. Build a new
                           db to change type.
--ephemeral                Server only. Ignores authorized peer store. Create a
                           cookie file holding a random authentication keypair
                           instead to allow local clients to make use of elevated
                           commands, like shutdown. Expects client pubkey in
                           envvars under CALLER_PUBKEY. Enforces 2-way auth.
--automated-node           Tells the DB whether the network node is automated by
                           the client. This affects the synchronization sequence
                           and only has an effect along with --ephemeral
--armorydb-port            DB port to connect to.
--armorydb-ip              DB IP to connect to.
--clear-mempool            Delete all zero confirmation transactions from the DB.
--satoshirpc-port          Set node RPC port
--satoshi-port             Set node P2P port
--public                   BIP150 auth will allow for anonymous requesters.
                           While only clients can be anon (servers/responders are
                           always auth'ed), both sides need to enable public
                           channels for the handshake to succeed. The DB then
                           listens on all interfaces instead of 127.0.0.1.
--public-withauth          Server only. The DB listens on all interfaces instead
                           of 127.0.0.1 and only accepts clients from its
                           authorized peers (2-way auth).
                           --public, --public-withauth and --ephemeral can't be
                           combined. With none of them, the DB listens on
                           127.0.0.1 with 1-way auth.
--offline                  Do not seek to connect with the ArmoryDB blockchain
                           service)"sv;

   std::cerr << helpMsg << std::endl;
}

/*
--checkchain               builds db (no scanning) with full txhints, then
                           verifies all tx (consensus and sigs).
*/

////////////////////////////////////////////////////////////////////////////////
const std::filesystem::path& Armory::Config::getDataDir()
{
   return BaseSettings::dataDir_;
}

////////////////////////////////////////////////////////////////////////////////
void Armory::Config::parseArgs(int argc, char* argv[], ProcessType procType)
{
   std::vector<std::string> lines;
   lines.reserve(argc);
   for (int i=1; i<argc; i++) {
      lines.emplace_back(argv[i], strlen(argv[i]));
   }
   std::filesystem::path own{argv[0]};
   Pathing::own_ = std::filesystem::absolute(own).parent_path();
   parseArgs(lines, procType);
}

////////////////////////////////////////////////////////////////////////////////
void Armory::Config::parseArgs(
   const std::vector<std::string>& lines, ProcessType procType)
{
   std::unique_lock<std::mutex> lock(BaseSettings::configMutex_);
   if (BaseSettings::initCount_++ > 0) {
      LOGERR << "Trying to override config";
      throw std::runtime_error("Trying to override config");
   }

   /*
   1. figure out the network (mainnet, testnet, unit tests)
   2. figure out the datadir
   3. grab the config file if any, parse and add to arg map
   4. finally, parse arg map for everything else
   */

   try {
      //parse command line args
      std::map<std::string, std::string> args;
      for (const auto& line : lines) {
         if (line == ("--help")) {
            printHelp();
            exit(0);
         }

         //strip '--' from the line if present
         std::string_view lineView(line);
         if (line.size() > 2 && line[0] == '-' && line[1] == '-') {
            lineView = std::string_view (&line[2], line.size() - 2);
         }
         auto keyVal = SettingsUtils::getKeyValFromLine(lineView, '=');
         args.emplace(
            keyVal.first,
            SettingsUtils::stripQuotes(keyVal.second)
         );
      }

      //figure out the network
      BitcoinSettings::processArgs(args);

      //datadir
      BaseSettings::detectDataDir(args);

      //get config file
      auto configPath = std::filesystem::path(getDataDir()) / "armorydb.conf";
      if (FileUtils::pathExists(configPath, 2)) {
         Config::File cf(configPath);
         auto mapIter = cf.keyvalMap_.find("datadir");
         if (mapIter != cf.keyvalMap_.end()) {
            throw DbErrorMsg("datadir is illegal in .conf file");
         }
         //a network on the command line overrides the one in the file
         const auto networkFlags = {"testnet", "regtest", "testnet4", "signet"};
         if (std::any_of(networkFlags.begin(), networkFlags.end(),
            [&args](const char* flag) { return args.contains(flag); })) {
            for (const auto& flag : networkFlags) {
               cf.keyvalMap_.erase(flag);
            }
         }

         //merge with regular file, then parse for the network arg again
         args.insert(cf.keyvalMap_.begin(), cf.keyvalMap_.end());
         BitcoinSettings::processArgs(args);
      }

      //parse for networking
      NetworkSettings::processArgs(args, procType);

      //parse for paths
      Pathing::processArgs(args, procType);

      //db settings
      DBSettings::processArgs(args);
   } catch (const Config::Error& e) {
      std::cerr << e.what() << std::endl;
      throw e;
   }
}

////////////////////////////////////////////////////////////////////////////////
void Armory::Config::reset()
{
   std::unique_lock<std::mutex> lock(BaseSettings::configMutex_);
   NetworkSettings::reset();
   Pathing::reset();
   DBSettings::reset();
   BaseSettings::reset();
}

////////////////////////////////////////////////////////////////////////////////
//
// SettingsUtils
//
////////////////////////////////////////////////////////////////////////////////
std::vector<std::string> SettingsUtils::getLines(
   const std::filesystem::path& path)
{
   std::vector<std::string> output;
   std::fstream inStream(path, std::ios_base::in);

   while (inStream.good()) {
      std::string str;
      std::getline(inStream, str);
      output.emplace_back(std::move(str));
   }
   return output;
}

////////////////////////////////////////////////////////////////////////////////
std::map<std::string, std::string> SettingsUtils::getKeyValsFromLines(
   const std::vector<std::string>& lines, char delim)
{
   std::map<std::string, std::string> output;
   for (auto& line : lines) {
      auto keyval = getKeyValFromLine(line, delim);
      if (keyval.first.empty()) {
         continue;
      }
      output.emplace(keyval);
   }
   return output;
}

////////////////////////////////////////////////////////////////////////////////
std::pair<std::string_view, std::string_view> SettingsUtils::getKeyValFromLine(
   const std::string_view& line, char delim)
{
   //std::stringstream ss(line);
   std::pair<std::string_view, std::string_view> output;

   //key
   auto iter = line.begin();
   while (iter != line.end()) {
      if (*iter == delim) {
         output.first = std::string_view(line.begin(), iter - line.begin());
         break;
      }
      ++iter;
   }

   if (iter != line.end()) {
      /* we're not at the end of the line, there's a value to parse */
      //skip the the delimiter
      ++iter;
      output.second = std::string_view(iter, line.end()-iter);
   } else {
      /* we're at the end of the line, there's only a key */
      output.first = line;
   }
   return output;
}

////////////////////////////////////////////////////////////////////////////////
std::vector<std::string> SettingsUtils::keyValToArgv(
   const std::map<std::string, std::string>& keyValMap)
{
   std::vector<std::string> argv;
   argv.reserve(keyValMap.size());

   for (const auto& keyval : keyValMap) {
      std::stringstream ss;
      if (keyval.first.compare(0, 2, "--") != 0) {
         ss << "--";
      }
      ss << keyval.first;

      if (!keyval.second.empty()) {
         ss << "=" << keyval.second;
      }
      argv.emplace_back(ss.str());
   }
   return argv;
}

////////////////////////////////////////////////////////////////////////////////
std::string_view SettingsUtils::stripQuotes(const std::string_view& input)
{
   if (input.empty()) {
      return {};
   }

   size_t start = 0;
   size_t len = input.size();

   auto& first_char = input[0];
   auto& last_char = input[len - 1];

   if (first_char == '\"' || first_char == '\'') {
      start = 1;
      --len;
   }

   if (len > 0 && (last_char == '\"' || last_char == '\'')) {
      --len;
   }

   return std::string_view(input.begin() + start, len);
}

////////////////////////////////////////////////////////////////////////////////
//
// BaseSettings
//
////////////////////////////////////////////////////////////////////////////////
std::mutex BaseSettings::configMutex_;
std::filesystem::path BaseSettings::dataDir_;
unsigned BaseSettings::initCount_ = 0;

void BaseSettings::detectDataDir(std::map<std::string, std::string>& args)
{
   //figure out the datadir
   bool isAuto = false;
   auto argIter = args.find("datadir");
   if (argIter != args.end()) {
      dataDir_ = argIter->second;
      args.erase(argIter);
   } else {
      switch (BitcoinSettings::getMode())
      {
         case NETWORK_MODE_MAINNET:
         {
            dataDir_ = MAINNET_DEFAULT_DATADIR;
            break;
         }

         case NETWORK_MODE_TESTNET:
         {
            dataDir_ = TESTNET_DEFAULT_DATADIR;
            break;
         }

         case NETWORK_MODE_REGTEST:
         {
            dataDir_ = REGTEST_DEFAULT_DATADIR;
            break;
         }

         case NETWORK_MODE_TESTNET4:
         {
            dataDir_ = TESTNET4_DEFAULT_DATADIR;
            break;
         }

         case NETWORK_MODE_SIGNET:
         {
            dataDir_ = SIGNET_DEFAULT_DATADIR;
            break;
         }

         default:
            LOGERR << "unexpected network mode";
            throw std::runtime_error("unexpected network mode");
      }

      dataDir_ = FileUtils::getUserHomePath() / dataDir_;
      isAuto = true;
   }

   dataDir_ = std::filesystem::absolute(dataDir_);
   if (!isAuto) {
      return;
   }

   //we are using the default datadir, let's check if it exists
   FileUtils::createDirectory(dataDir_);
}

void BaseSettings::reset()
{
   dataDir_.clear();
   initCount_ = 0;
}

////////////////////////////////////////////////////////////////////////////////
//
// DBSettings
//
////////////////////////////////////////////////////////////////////////////////
BdmInitMode DBSettings::initMode_ = BdmInitMode::RESUME;
ARMORY_DB_TYPE DBSettings::armoryDbType_ = ARMORY_DB_TYPE::Bare;
SOCKET_SERVICE DBSettings::service_ = SERVICE_WEBSOCKET;

unsigned DBSettings::ramUsage_ = DEFAULT_RAM_USAGE;
unsigned DBSettings::threadCount_ = std::thread::hardware_concurrency();
unsigned DBSettings::zcThreadCount_ = DEFAULT_ZCTHREAD_COUNT;
unsigned DBSettings::rewindCount_ = 100;

bool DBSettings::reportProgress_ = true;
bool DBSettings::checkChain_ = false;
bool DBSettings::disableZC_ = false;
bool DBSettings::clearMempool_ = false;
bool DBSettings::checkTxHints_ = false;
bool DBSettings::automatedNode_ = false;

uint64_t DBSettings::xorKey_ = 0;

////////////////////////////////////////////////////////////////////////////////
ARMORY_DB_TYPE DBSettings::getDbType()
{
   return armoryDbType_;
}

void DBSettings::setServiceType(SOCKET_SERVICE _type)
{
   service_ = _type;
}

SOCKET_SERVICE DBSettings::getServiceType()
{
   return service_;
}

unsigned DBSettings::threadCount()
{
   return threadCount_;
}

unsigned DBSettings::ramUsage()
{
   return ramUsage_;
}

unsigned DBSettings::zcThreadCount()
{
   return zcThreadCount_;
}

unsigned DBSettings::rewindCount()
{
   return rewindCount_;
}

bool DBSettings::checkChain()
{
   return checkChain_;
}

bool DBSettings::enableZC()
{
   if (disableZC_) {
      if (service_ == SERVICE_UNITTEST ||
         service_ == SERVICE_UNITTEST_WITHWS) {
         //only permit zc disabling in test runs
         return false;
      }
   }
   return true;
}

BdmInitMode DBSettings::initMode()
{
   return initMode_;
}

bool DBSettings::clearMempool()
{
   return clearMempool_;
}

bool DBSettings::reportProgress()
{
   return reportProgress_;
}

bool DBSettings::checkTxHints()
{
   return checkTxHints_;
}

bool DBSettings::automatedNode()
{
   if (NetworkSettings::ephemeralPeers()) {
      return automatedNode_;
   }
   return false;
}

////////
bool DBSettings::isXored()
{
   return xorKey_ != 0;
}

void DBSettings::setXorKey(uint64_t key)
{
   if (xorKey_ != 0) {
      throw std::runtime_error("already have a xor key set");
   }
   xorKey_ = key;
}

uint64_t DBSettings::getXorKey()
{
   return xorKey_;
}

////////////////////////////////////////////////////////////////////////////////
void DBSettings::processArgs(const std::map<std::string, std::string>& args)
{
   //db init options
   auto iter = args.find("rescan");
   if (iter != args.end()) {
      initMode_ = BdmInitMode::RESCAN;
   }

   iter = args.find("rebuild");
   if (iter != args.end()) {
      initMode_ = BdmInitMode::REBUILD;
   }

   /*iter = args.find("checkchain");
   if (iter != args.end()) {
      checkChain_ = true;
   }*/

   iter = args.find("disable-zc");
   if (iter != args.end()) {
      //only has an effect while running unit tests
      disableZC_ = true;
   }

   iter = args.find("clear-mempool");
   if (iter != args.end()) {
      clearMempool_ = true;
   }

   iter = args.find("check-txhints");
   if (iter != args.end()) {
      checkTxHints_ = true;
   }

   //db type
   iter = args.find("db-type");
   if (iter != args.end()) {
      if (iter->second == "DB_BARE") {
         armoryDbType_ = ARMORY_DB_TYPE::Bare;
      } else if (iter->second == "DB_FULL") {
         armoryDbType_ = ARMORY_DB_TYPE::Full;
      } else if (iter->second == "DB_SUPER") {
         armoryDbType_ = ARMORY_DB_TYPE::Super;
      } else {
         std::cout << "Error: unexpected DB type: " << iter->second << std::endl;
         printHelp();
         exit(0);
      }
   }

   //resource control
   iter = args.find("thread-count");
   if (iter != args.end()) {
      int val = 0;
      try {
         val = stoi(iter->second); }
      catch (...) {}

      if (val > 0) {
         threadCount_ = val;
      }
   }

   iter = args.find("ram-usage");
   if (iter != args.end()) {
      int val = 0;
      try {
         val = stoi(iter->second);
      } catch (...) {}

      if (val > 0) {
         ramUsage_ = val;
      }
   }

   iter = args.find("zcthread-count");
   if (iter != args.end()) {
      int val = 0;
      try {
         val = stoi(iter->second);
      } catch (...) {}

      if (val > 0) {
         zcThreadCount_ = val;
      }
   }

   iter = args.find("rewind-blocks");
   if (iter != args.end()) {
      int val = -1;
      try {
         val = stoi(iter->second);
      } catch (...) {}

      if (val > -1) {
         rewindCount_ = val;
      }
   }

   iter = args.find("automated-node");
   if (iter != args.end()) {
      automatedNode_ = true;
   }
}

////////////////////////////////////////////////////////////////////////////////
std::string DBSettings::getCookie(const std::filesystem::path& datadir)
{
   auto cookie_path = datadir / ".cookie_";
   auto lines = SettingsUtils::getLines(cookie_path);
   if (lines.size() != 2) {
      return {};
   }
   return lines[0];
}

////////////////////////////////////////////////////////////////////////////////
std::string DBSettings::getDbModeStr()
{
   switch(getDbType())
   {
      case ARMORY_DB_TYPE::Bare:
         return "DB_BARE";

      case ARMORY_DB_TYPE::Full:
         return "DB_FULL";
   
      case ARMORY_DB_TYPE::Super:
         return "DB_SUPER";

      default:
         throw std::runtime_error("invalid db type!");
   }
}

////////////////////////////////////////////////////////////////////////////////
void DBSettings::reset()
{
   initMode_ = BdmInitMode::RESUME;
   armoryDbType_ = ARMORY_DB_TYPE::Full;
   service_ = SERVICE_WEBSOCKET;

   ramUsage_ = DEFAULT_RAM_USAGE;
   threadCount_ = std::thread::hardware_concurrency();
   zcThreadCount_ = DEFAULT_ZCTHREAD_COUNT;

   reportProgress_ = true;
   checkChain_ = false;
   clearMempool_ = false;
   automatedNode_ = false;
   disableZC_ = false;

   xorKey_ = 0;
}

////////////////////////////////////////////////////////////////////////////////
//
// NetworkSettings
//
////////////////////////////////////////////////////////////////////////////////
NetworkSettings::NodePair NetworkSettings::bitcoinNodes_;
NetworkSettings::RpcPtr NetworkSettings::rpcNode_;

Network::port_t NetworkSettings::btcPort_ = UINT16_MAX;
Network::port_t NetworkSettings::dbPort_ = UINT16_MAX;
Network::port_t NetworkSettings::rpcPort_ = UINT16_MAX;
std::string NetworkSettings::dbIP_;

bool NetworkSettings::ephemeralPeers_;
ServerMode NetworkSettings::serverMode_ = ServerMode::Undefined;
bool NetworkSettings::offline_ = false;

BinaryData NetworkSettings::uiPublicKey_;

////////////////////////////////////////////////////////////////////////////////
void NetworkSettings::processArgs(
   const std::map<std::string, std::string>& args,
   ProcessType procType)
{
   //db port
   auto iter = args.find("armorydb-port");
   if (iter != args.end()) {
      auto portSv = SettingsUtils::stripQuotes(iter->second);
      auto [ptr, ec] = std::from_chars(portSv.data(),
         portSv.data() + portSv.size(), dbPort_);

      if (ec != std::errc{} || dbPort_ == 0 || dbPort_ == UINT16_MAX) {
         std::cout << "Invalid listen port, falling back to default: " <<
            portSv << ", " << dbPort_ << std::endl;
         dbPort_ = UINT16_MAX;
      }
   }

   //node port
   iter = args.find("satoshi-port");
   if (iter != args.end()) {
      auto portSv = SettingsUtils::stripQuotes(iter->second);
      auto [ptr, ec] = std::from_chars(portSv.data(),
         portSv.data() + portSv.size(), btcPort_);

      if (ec != std::errc{} || btcPort_ == 0 || btcPort_ == UINT16_MAX) {
         std::cout << "Invalid node port, falling back to default" << std::endl;
         btcPort_ = UINT16_MAX;
      }
   }

   //rpc port
   iter = args.find("satoshirpc-port");
   if (iter != args.end()) {
      auto portSv = SettingsUtils::stripQuotes(iter->second);
      auto [ptr, ec] = std::from_chars(portSv.data(),
         portSv.data() + portSv.size(), rpcPort_);

      if (ec != std::errc{} || rpcPort_ == 0 || rpcPort_ == UINT16_MAX) {
         std::cout << "Invalid rpc port, falling back to default" << std::endl;
         rpcPort_ = UINT16_MAX;
      }
   }

   //db IP
   iter = args.find("armorydb-ip");
   if (iter != args.end()) {
      dbIP_ = SettingsUtils::stripQuotes(iter->second);
   } else {
      dbIP_ = "127.0.0.1";
   }

   //network type
   if (args.find("testnet") != args.end()) {
      selectNetwork(NETWORK_MODE_TESTNET);
   } else if (args.find("regtest") != args.end()) {
      selectNetwork(NETWORK_MODE_REGTEST);
   } else if (args.find("testnet4") != args.end()) {
      selectNetwork(NETWORK_MODE_TESTNET4);
   } else if (args.find("signet") != args.end()) {
      selectNetwork(NETWORK_MODE_SIGNET);
   } else {
      selectNetwork(NETWORK_MODE_MAINNET);
   }

   //server mode: --public, --public-withauth and --ephemeral each set one,
   //and they can't be combined
   auto setServerMode = [](ServerMode mode)
   {
      if (serverMode_ != ServerMode::Undefined && serverMode_ != mode) {
         throw DbErrorMsg("--public, --public-withauth and --ephemeral "
            "are mutually exclusive");
      }
      serverMode_ = mode;
   };

   //public: 1-way auth
   iter = args.find("public");
   if (iter != args.end()) {
      setServerMode(ServerMode::OneWayPublic);
   }

   //public with 2-way auth
   iter = args.find("public-withauth");
   if (iter != args.end()) {
      setServerMode(ServerMode::TwoWayPublic);
   }

   //offline
   iter = args.find("offline");
   if (iter != args.end()) {
      offline_ = true;
   }

   //ui pubkey
   iter = args.find("uiPubKey");
   if (iter != args.end()) {
      uiPublicKey_ = READHEX(iter->second);
   }

   //cookie
   iter = args.find("ephemeral");
   if (iter != args.end()) {
      ephemeralPeers_ = true;
      setServerMode(ServerMode::TwoWayLocal);
   }

   //no mode set: local, 1-way auth
   if (serverMode_ == ServerMode::Undefined) {
      serverMode_ = ServerMode::OneWayLocal;
   }

   if (offline_) {
      return;
   }

   if (procType == ProcessType::DB) {
      createNodes();
   }
}

////////////////////////////////////////////////////////////////////////////////
void NetworkSettings::selectNetwork(NETWORK_MODE mode)
{
   switch (mode)
   {
      case NETWORK_MODE_MAINNET:
      {
         if (rpcPort_ == UINT16_MAX) {
            rpcPort_ = RPC_PORT_MAINNET;
         }

         if (dbPort_ == UINT16_MAX) {
            dbPort_ = LISTEN_PORT_MAINNET;
         }

         if (btcPort_ == UINT16_MAX) {
            btcPort_ = NODE_PORT_MAINNET;
         }
         break;
      }

      case NETWORK_MODE_TESTNET:
      {
         if (rpcPort_ == UINT16_MAX) {
            rpcPort_ = RPC_PORT_TESTNET;
         }

         if (dbPort_ == UINT16_MAX) {
            dbPort_ = LISTEN_PORT_TESTNET;
         }

         if (btcPort_ == UINT16_MAX) {
            btcPort_ = NODE_PORT_TESTNET;
         }
         break;
      }

      case NETWORK_MODE_REGTEST:
      {
         if (rpcPort_ == UINT16_MAX) {
            rpcPort_ = RPC_PORT_REGTEST;
         }

         if (dbPort_ == UINT16_MAX) {
            dbPort_ = LISTEN_PORT_REGTEST;
         }

         if (btcPort_ == UINT16_MAX) {
            btcPort_ = NODE_PORT_REGTEST;
         }
         break;
      }

      case NETWORK_MODE_TESTNET4:
      {
         if (rpcPort_ == UINT16_MAX) {
            rpcPort_ = RPC_PORT_TESTNET4;
         }

         if (dbPort_ == UINT16_MAX) {
            dbPort_ = LISTEN_PORT_TESTNET4;
         }

         if (btcPort_ == UINT16_MAX) {
            btcPort_ = NODE_PORT_TESTNET4;
         }
         break;
      }

      case NETWORK_MODE_SIGNET:
      {
         if (rpcPort_ == UINT16_MAX) {
            rpcPort_ = RPC_PORT_SIGNET;
         }

         if (dbPort_ == UINT16_MAX) {
            dbPort_ = LISTEN_PORT_SIGNET;
         }

         if (btcPort_ == UINT16_MAX) {
            btcPort_ = NODE_PORT_SIGNET;
         }
         break;
      }

      default:
         throw std::runtime_error("unexpected network mode");
   }
}

////////////////////////////////////////////////////////////////////////////////
void NetworkSettings::setDbPort(Network::port_t port)
{
   dbPort_ = port;
}

////
Network::port_t NetworkSettings::btcPort()
{
   return btcPort_;
}

Network::port_t NetworkSettings::dbPort()
{
   return dbPort_;
}

Network::port_t NetworkSettings::rpcPort()
{
   return rpcPort_;
}

const std::string& NetworkSettings::dbIP()
{
   return dbIP_;
}

////////////////////////////////////////////////////////////////////////////////
void NetworkSettings::createNodes()
{
   auto magicBytes = BitcoinSettings::getMagicBytes();
   if (DBSettings::getServiceType() == SERVICE_WEBSOCKET) {
      bitcoinNodes_.first = std::make_shared<Node::Core::P2P::Peer>(
         "127.0.0.1", btcPort_, "satoshi_p2p_main",
         *(uint32_t*)magicBytes.getPtr(), false
      );

      bitcoinNodes_.second = std::make_shared<Node::Core::P2P::Peer>(
         "127.0.0.1", btcPort_, "satoshi_p2p_watcher",
         *(uint32_t*)magicBytes.getPtr(), true
      );

      //is rpc log/pass set via envvars?
      std::string rpcUser, rpcPass;
      auto rpcUserPtr = std::getenv("CORERPCLOG");
      auto rpcPassPtr = std::getenv("CORERPCPASS");
      if (rpcUserPtr != nullptr && rpcPassPtr != nullptr) {
         rpcUser = std::string{ rpcUserPtr };
         rpcPass = std::string{ rpcPassPtr };
      }
      rpcNode_ = std::make_shared<Node::Core::RPC::Client>(rpcUser, rpcPass);
   } else {
      auto primary = std::make_shared<NodeUnitTest>(
         *(uint32_t*)magicBytes.getPtr(), false
      );

      auto watcher = std::make_shared<NodeUnitTest>(
         *(uint32_t*)magicBytes.getPtr(), true
      );

      bitcoinNodes_.first = primary;
      bitcoinNodes_.second = watcher;
      rpcNode_ = std::make_shared<NodeRPC_UnitTest>(primary, watcher);
   }
}

////////////////////////////////////////////////////////////////////////////////
const NetworkSettings::NodePair& NetworkSettings::bitcoinNodes()
{
   return bitcoinNodes_;
}

////////////////////////////////////////////////////////////////////////////////
NetworkSettings::RpcPtr NetworkSettings::rpcNode()
{
   return rpcNode_;
}

////////////////////////////////////////////////////////////////////////////////
void NetworkSettings::reset()
{
   bitcoinNodes_.first.reset();
   bitcoinNodes_.second.reset();
   rpcNode_.reset();

   btcPort_ = UINT16_MAX;
   dbPort_ = UINT16_MAX;
   rpcPort_ = UINT16_MAX;
   dbIP_.clear();

   ephemeralPeers_ = false;
   serverMode_ = ServerMode::Undefined;
   offline_ = false;
}

////////////////////////////////////////////////////////////////////////////////
//
// Pathing
//
////////////////////////////////////////////////////////////////////////////////
std::filesystem::path Pathing::blkFilePath_;
std::filesystem::path Pathing::dbDir_;
std::filesystem::path Pathing::own_;

void Pathing::processArgs(const std::map<std::string, std::string>& args,
   ProcessType procType)
{
   //paths
   auto iter = args.find("dbdir");
   if (iter != args.end()) {
      dbDir_ = SettingsUtils::stripQuotes(iter->second);
   }

   iter = args.find("satoshi-datadir");
   if (iter != args.end()) {
      blkFilePath_ = SettingsUtils::stripQuotes(iter->second);
   }

   bool autoDbDir = false;
   if (dbDir_.empty()) {
      dbDir_ = Config::getDataDir() / DEFAULT_DBDIR_SUFFIX;
      autoDbDir = true;
   }

   if (blkFilePath_.empty()) {
      switch (BitcoinSettings::getMode())
      {
         case NETWORK_MODE_MAINNET:
         {
            blkFilePath_ = MAINNET_DEFAULT_BLOCKPATH;
            break;
         }

         case NETWORK_MODE_REGTEST:
         {
            blkFilePath_ = REGTEST_DEFAULT_BLOCKPATH;
            break;
         }

         case NETWORK_MODE_TESTNET4:
         {
            blkFilePath_ = TESTNET4_DEFAULT_BLOCKPATH;
            break;
         }

         case NETWORK_MODE_SIGNET:
         {
            blkFilePath_ = SIGNET_DEFAULT_BLOCKPATH;
            break;
         }

         default:
            blkFilePath_ = TESTNET_DEFAULT_BLOCKPATH;
      }
      blkFilePath_ = FileUtils::getUserHomePath() / blkFilePath_;
   }

   //expand paths if necessary
   dbDir_ = std::filesystem::absolute(dbDir_);
   blkFilePath_ = std::filesystem::absolute(blkFilePath_);

   //check block file path ends in "blocks"
   if (blkFilePath_.filename() != "blocks") {
      blkFilePath_ = blkFilePath_ / "blocks";
   }

   //test all paths
   if (!FileUtils::pathExists(getDataDir(), 6)) {
      throw DbErrorMsg(std::format("{} is not a valid datadir path",
         getDataDir().string()));
   }

   if (procType != ProcessType::DB) {
      //path checks past this point only apply to ArmoryDB
      return;
   }

   if (NetworkSettings::isOffline()) {
      //skip checks on block and db folders in offline mode
      return;
   }

   //create dbdir if set automatically
   if (autoDbDir) {
      if (!FileUtils::pathExists(dbDir_, 0)) {
         std::filesystem::create_directory(dbDir_);
      }
   }

   //now for the regular test, let it throw if it fails
   if (!FileUtils::pathExists(dbDir_, 6)) {
      std::string errMsg = dbDir_.string() + " is not a valid db path";
      throw DbErrorMsg(errMsg); 
   }

   /*
   TODO: differentiate path defaults and checks between local automated
      bitcoind, local manual bitcoind and remote armorydb
   */

   if (!NetworkSettings::isOffline()) {
      if (!FileUtils::pathExists(blkFilePath_, 2)) {
         throw DbErrorMsg({ blkFilePath_.string() +
            " is not a valid blockchain data path" });
      }
   }
}

////////////////////////////////////////////////////////////////////////////////
void Pathing::reset()
{
   blkFilePath_.clear();
   dbDir_.clear();
}

////////////////////////////////////////////////////////////////////////////////
std::filesystem::path Pathing::logFilePath(const std::string& logName)
{
   return getDataDir() / std::format("{}.txt", logName);
}

////
const std::filesystem::path& Pathing::blkFilePath()
{
   return blkFilePath_;
}

////
const std::filesystem::path& Pathing::dbDir()
{
   return dbDir_;
}

////
const std::filesystem::path& Pathing::runningDir()
{
   return own_;
}

////////////////////////////////////////////////////////////////////////////////
//
// ConfigFile
//
////////////////////////////////////////////////////////////////////////////////
Config::File::File(const std::filesystem::path& path)
{
   auto lines = SettingsUtils::getLines(path);
   for (auto& line : lines) {
      auto keyval = SettingsUtils::getKeyValFromLine(line, '=');

      if (keyval.first.empty()) {
         continue;
      }
      if (keyval.first.compare(0, 1, "#") == 0) {
         continue;
      }
      keyvalMap_.insert(make_pair(
         keyval.first, SettingsUtils::stripQuotes(keyval.second)));
   }
}

////////////////////////////////////////////////////////////////////////////////
std::vector<BinaryData> Config::File::fleshOutArgs(
   const std::string& path, const std::vector<BinaryData>& argv)
{
   //sanity check
   if (path.empty()) {
      throw std::runtime_error("invalid config file path");
   }
   //remove first arg
   auto binaryPath = argv.front();
   std::vector<std::string> arg_minus_1;

   auto argvIter = argv.begin() + 1;
   while (argvIter != argv.end()) {
      arg_minus_1.emplace_back(std::string{
         (*argvIter).getCharPtr(), (*argvIter).getSize()
      });
      ++argvIter;
   }

   //break down string vector
   auto keyValMap = SettingsUtils::getKeyValsFromLines(arg_minus_1, '=');

   //complete config file path
   auto configFilePath = std::filesystem::path(MAINNET_DEFAULT_DATADIR);
   if (keyValMap.find("--testnet") != keyValMap.end()) {
      configFilePath = TESTNET_DEFAULT_DATADIR;
   } else if (keyValMap.find("--regtest") != keyValMap.end()) {
      configFilePath = REGTEST_DEFAULT_DATADIR;
   }

   auto datadir_iter = keyValMap.find("--datadir");
   if (datadir_iter != keyValMap.end() && !datadir_iter->second.empty()) {
      configFilePath = datadir_iter->second;
   }
   configFilePath = std::filesystem::absolute(configFilePath / path);

   //process config file
   Config::File cfile(configFilePath);
   if (cfile.keyvalMap_.empty()) {
      return argv;
   }

   //merge with argv
   for (auto& keyval : cfile.keyvalMap_) {
      //skip if argv already has this key
      std::stringstream argss;
      if (keyval.first.compare(0, 2, "--") != 0) {
         argss << "--";
      }
      argss << keyval.first;

      auto keyiter = keyValMap.find(argss.str());
      if (keyiter != keyValMap.end()) {
         continue;
      }
      keyValMap.emplace(keyval);
   }

   //convert back to string list format
   auto newArgs = SettingsUtils::keyValToArgv(keyValMap);

   //prepend the binary path and return
   std::vector<BinaryData> fleshedOutArgs;
   fleshedOutArgs.reserve(newArgs.size() + 1);
   fleshedOutArgs.emplace_back(binaryPath);
   for (const auto& newArg : newArgs) {
      auto bdStr = BinaryData::fromString(newArg);
      fleshedOutArgs.emplace_back(std::move(bdStr));
   }
   return fleshedOutArgs;
}
