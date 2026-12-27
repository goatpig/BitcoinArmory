////////////////////////////////////////////////////////////////////////////////
//                                                                            //
//                                                                            //
//  Copyright (C) 2016-2026, goatpig                                          //
//  Distributed under the MIT license                                         //
//  See LICENSE-MIT or https://opensource.org/licenses/MIT                    //
//                                                                            //
////////////////////////////////////////////////////////////////////////////////

#ifdef _WIN32
   #include <winsock2.h>
   #include <windows.h>
#endif

#include "TestUtils.h"
#include <reorgTest/blkdata.h>

#include <Utils/ArmoryConfig.h>
#include <Utils/FileUtils.h>
#include <Utils/UniversalTimer.h>
#include <Ledgers/LedgerEntry.h>

#include <Wallets/Seeds/Seeds.h>
#include <Wallets/IOHeader.h>
#include <Wallets/GetPassphrase.h>
#include <Wallets/Accounts/AccountTypes.h>
#include <Wallets/Accounts/AddressAccounts.h>
#include <Signer/ScriptSpender.h>
#include <Signer/PSBT.h>
#include <Signer/LegacySigner.h>
#include <BDM_mainthread.h>
#include <CoinSelection.h>

using namespace Armory;
using namespace Armory::Signing;
using namespace std::string_view_literals;
using namespace std::chrono_literals;

namespace {
   std::shared_ptr<ScriptSpender> getSpenderPtr(
      const UTXO& utxo, bool RBF=false)
   {
      auto spender = std::make_shared<ScriptSpender>(utxo);
      if (RBF) {
         spender->setSequence(UINT32_MAX - 2);
      }
      return spender;
   }
}

////////////////////////////////////////////////////////////////////////////////
// RecipientTest
TEST(RecipientTest, OpReturn_Size)
{
   //getSize has to match the serialized txout
   for (size_t len : {0, 1, 17, 75, 76, 80}) {
      Recipient_OPRETURN recipient{
         BinaryData::fromString(std::string(len, 'a'))};
      EXPECT_EQ(recipient.getSize(),
         recipient.getSerializedScript().getSize()) << len;
   }
}

TEST(RecipientTest, P2PK_Size)
{
   //getSize has to match the serialized txout
   for (size_t len : {33, 65}) {
      std::string raw(len, '\x11');
      raw[0] = len == 33 ? '\x02' : '\x04';
      auto pubkey = BinaryData::fromString(raw);
      Recipient_P2PK recipient{pubkey, 1000};
      EXPECT_EQ(recipient.getSize(),
         recipient.getSerializedScript().getSize()) << len;
   }
}

////////////////////////////////////////////////////////////////////////////////
// CoinSelectionTest
class CoinSelectionTest : public ::testing::Test
{
protected:
   void SetUp() override
   {
      Config::DBSettings::setServiceType(SERVICE_UNITTEST);
      Config::parseArgs({
         "--offline",
         "--testnet"
      }, Config::ProcessType::DB);
   }

   void TearDown() override
   {
      Config::reset();
      CLEANUP_ALL_TIMERS();
   }
};

TEST_F(CoinSelectionTest, NoDuplicateUtxo)
{
   //two utxos on the same script, both needed, more outputs than inputs
   const unsigned topHeight = 1000;
   auto script = BtcUtils::getP2PKHScript(
      READHEX("00112233445566778899aabbccddeeff00112233"));
   auto txHash = READHEX(
      "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899");

   std::vector<UTXO> utxos;
   for (unsigned i = 0; i < 2; i++) {
      UTXO utxo(COIN, topHeight - 10, 0, i, txHash, script);
      utxo.txinRedeemSizeBytes = 148;
      utxos.push_back(utxo);
   }

   std::map<unsigned, std::vector<std::shared_ptr<ScriptRecipient>>> recipients;
   recipients[0].push_back(std::make_shared<Recipient_P2PKH>(
      READHEX("1111111111111111111111111111111111111111"), 75000000));
   recipients[0].push_back(std::make_shared<Recipient_P2PKH>(
      READHEX("2222222222222222222222222222222222222222"), 75000000));

   CoinSelection::PaymentStruct payStruct(recipients, 0, 10.0f, 0);
   CoinSelection::Selector selector(
      [&utxos](uint64_t)->std::vector<UTXO> { return utxos; },
      {}, 2 * COIN, topHeight);

   auto selection = selector.getUtxoSelectionForRecipients(payStruct, utxos);
   std::set<UTXO> unique(selection.utxoVec_.begin(), selection.utxoVec_.end());
   EXPECT_EQ(selection.utxoVec_.size(), 2U);
   EXPECT_EQ(unique.size(), selection.utxoVec_.size());
}

TEST_F(CoinSelectionTest, ManyUtxo_DoubleSpendVal_StopsAtBestTally)
{
   std::vector<UTXO> utxos(3);
   for (unsigned i = 0; i < 3; i++) {
      utxos[i].amount = 10 * COIN;
      utxos[i].txOutIndex = i;
   }
   auto selection = CoinSelection::CoinSubSelection::
      selectManyUtxo_DoubleSpendVal(utxos, 10 * COIN, 0);
   EXPECT_EQ(selection.size(), 2U);
}

TEST_F(CoinSelectionTest, SmallUtxos_EstimatedFeeTooLow)
{
   //the fee that sorts out the selections is an estimate, there has to be
   //one that pays the actual fee when the wallet can afford it
   const unsigned topHeight = 1000;
   auto script = BtcUtils::getP2PKHScript(
      READHEX("00112233445566778899aabbccddeeff00112233"));
   auto txHash = READHEX(
      "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899");

   std::vector<UTXO> utxos;
   for (uint64_t amount : {2741, 5000, 5000, 5000}) {
      UTXO utxo(amount, topHeight - 10, 0, utxos.size(), txHash, script);
      utxo.txinRedeemSizeBytes = 148;
      utxos.push_back(utxo);
   }

   for (uint64_t spend = 600; spend <= 5100; spend += 100) {
      std::map<unsigned, std::vector<std::shared_ptr<ScriptRecipient>>> recs;
      recs[0].push_back(std::make_shared<Recipient_P2PKH>(
         READHEX("1111111111111111111111111111111111111111"), spend));
      CoinSelection::PaymentStruct payStruct(recs, 0, 20.0f, 0);
      CoinSelection::Selector selector(
         [&utxos](uint64_t)->std::vector<UTXO> { return utxos; },
         {}, 17741, topHeight);

      CoinSelection::UtxoSelection selection;
      ASSERT_NO_THROW(selection =
         selector.getUtxoSelectionForRecipients(payStruct, utxos)) << spend;
      EXPECT_GE(selection.value_, spend + selection.fee_) << spend;
      EXPECT_GE(selection.fee_, 20 * selection.size_) << spend;
   }

   //no more utxos than it takes: each is worth 340 once its cost is paid,
   //the outputs and the header cost 880
   utxos.clear();
   for (unsigned i = 0; i < 200; i++) {
      UTXO utxo(3300, topHeight - 10, 0, i, txHash, script);
      utxo.txinRedeemSizeBytes = 148;
      utxos.push_back(utxo);
   }
   std::map<unsigned, std::vector<std::shared_ptr<ScriptRecipient>>> recs;
   recs[0].push_back(std::make_shared<Recipient_P2PKH>(
      READHEX("1111111111111111111111111111111111111111"), 5000));
   CoinSelection::PaymentStruct payStruct(recs, 0, 20.0f, 0);
   CoinSelection::Selector selector(
      [&utxos](uint64_t)->std::vector<UTXO> { return utxos; },
      {}, 200 * 3300, topHeight);
   auto selection = selector.getUtxoSelectionForRecipients(payStruct, utxos);
   EXPECT_LE(selection.utxoVec_.size(), 20U);
}

TEST_F(CoinSelectionTest, FleshOut_UtxoBelowItsCost)
{
   //utxos are added to match the number of outputs, only if they pay for
   //themselves and the result has change
   const unsigned topHeight = 1000;
   auto txHash = READHEX(
      "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899");
   auto hash = READHEX("00112233445566778899aabbccddeeff00112233");

   auto select = [&](uint64_t smallest, uint64_t spend,
      unsigned recCount, bool sw)
   {
      std::vector<UTXO> utxos;
      for (uint64_t amount : {uint64_t(100000), smallest}) {
         UTXO utxo(amount, topHeight - 10, 0, utxos.size(), txHash,
            sw ? BtcUtils::getP2WPKHOutputScript(hash) :
            BtcUtils::getP2PKHScript(hash));
         utxo.txinRedeemSizeBytes = sw ? 41 : 500;
         utxo.witnessDataSizeBytes = sw ? 108 : 0;
         utxo.isInputSW = sw;
         utxos.push_back(utxo);
      }

      std::map<unsigned, std::vector<std::shared_ptr<ScriptRecipient>>> recs;
      for (unsigned i = 0; i < recCount; i++) {
         recs[i].push_back(std::make_shared<Recipient_P2PKH>(
            READHEX("1111111111111111111111111111111111111111"),
            spend / recCount));
      }
      CoinSelection::PaymentStruct payStruct(recs, 0, 20.0f, 0);
      CoinSelection::Selector selector(
         [&utxos](uint64_t)->std::vector<UTXO> { return utxos; },
         {}, 100000 + smallest, topHeight);
      return selector.getUtxoSelectionForRecipients(payStruct, utxos);
   };

   //the change could pay for the small utxo, it's still a loss
   EXPECT_EQ(select(600, 50000, 1, false).utxoVec_.size(), 1U);

   //no change either way, the second utxo would go to the fee
   EXPECT_EQ(select(15000, 86000, 2, false).utxoVec_.size(), 1U);

   //worth 1 satoshi over its cost, less than the bytes that aren't counted:
   //the first utxo pays for all of these on its own
   for (uint64_t spend = 96400; spend <= 97020; spend += 2) {
      ASSERT_NO_THROW(select(1361, spend, 2, true)) << spend;
   }
}

TEST_F(CoinSelectionTest, NoDustChange)
{
   //nodes refuse a tx with change under 546, it goes to the fee instead
   const unsigned topHeight = 1000;
   auto script = BtcUtils::getP2PKHScript(
      READHEX("00112233445566778899aabbccddeeff00112233"));
   auto txHash = READHEX(
      "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899");
   UTXO utxo(100000, topHeight - 10, 0, 0, txHash, script);
   utxo.txinRedeemSizeBytes = 148;
   std::vector<UTXO> utxos{utxo};

   for (unsigned flags : {0, ADJUST_FEE}) {
      //flat fee, then rates
      for (float rate : {0.0f, 1.0f, 1.5f, 2.0f, 5.0f, 20.0f}) {
         uint64_t flatFee = rate == 0.0f ? 1000 : 0;
         unsigned withChange = 0, without = 0;
         for (uint64_t left = 0; left < 12000; left += 2) {
            uint64_t spend = 100000 - left;
            std::map<unsigned, std::vector<
               std::shared_ptr<ScriptRecipient>>> recs;
            recs[0].push_back(std::make_shared<Recipient_P2PKH>(
               READHEX("1111111111111111111111111111111111111111"), spend));
            CoinSelection::PaymentStruct payStruct(recs, flatFee, rate, flags);
            auto utxosCopy = utxos;
            CoinSelection::UtxoSelection selection(utxosCopy);
            try {
               selection.computeSizeAndFee(payStruct);
            } catch (const CoinSelection::CoinSelectionException&) {
               continue;
            }

            ASSERT_GE(selection.value_, spend + selection.fee_);
            auto change = selection.value_ - spend - selection.fee_;
            if (change != 0) {
               ++withChange;
               ASSERT_GE(change, 546U) << rate << " " << left;
            } else {
               ++without;
            }
            if (flatFee != 0) {
               ASSERT_LT(selection.fee_, flatFee + 546);
            }
         }
         EXPECT_GT(withChange, 0U) << rate;
         EXPECT_GT(without, 0U) << rate;
      }
   }
}

TEST_F(CoinSelectionTest, PreferConfirmedUtxos)
{
   const unsigned topHeight = 1000;
   auto script = BtcUtils::getP2PKHScript(
      READHEX("00112233445566778899aabbccddeeff00112233"));

   UTXO confirmed(COIN, topHeight - 10, 0, 0, READHEX(
      "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"), script);
   confirmed.txinRedeemSizeBytes = 148;
   UTXO zc(COIN, UINT32_MAX, 0, 0, READHEX(
      "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"), script);
   zc.txinRedeemSizeBytes = 148;

   std::map<unsigned, std::vector<std::shared_ptr<ScriptRecipient>>> recipients;
   recipients[0].push_back(std::make_shared<Recipient_P2PKH>(
      READHEX("1111111111111111111111111111111111111111"), COIN / 2));
   CoinSelection::PaymentStruct payStruct(recipients, 0, 10.0f, 0);

   std::vector<UTXO> v1{confirmed}, v2{zc};
   CoinSelection::UtxoSelection selConfirmed(v1), selZc(v2);
   auto scoreConfirmed = CoinSelection::SelectionScoring::computeScore(
      selConfirmed, payStruct, topHeight);
   auto scoreZc = CoinSelection::SelectionScoring::computeScore(
      selZc, payStruct, topHeight);
   EXPECT_GT(scoreConfirmed, scoreZc);
}

TEST_F(CoinSelectionTest, PreferOlderUtxos)
{
   //same value and script, only the confirmation count differs
   const unsigned topHeight = 1000;
   auto script = BtcUtils::getP2PKHScript(
      READHEX("00112233445566778899aabbccddeeff00112233"));

   UTXO old(COIN, 1, 0, 0, READHEX(
      "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"), script);
   old.txinRedeemSizeBytes = 148;
   UTXO recent(COIN, topHeight, 0, 0, READHEX(
      "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"), script);
   recent.txinRedeemSizeBytes = 148;

   std::map<unsigned, std::vector<std::shared_ptr<ScriptRecipient>>> recipients;
   recipients[0].push_back(std::make_shared<Recipient_P2PKH>(
      READHEX("1111111111111111111111111111111111111111"), COIN / 2));
   CoinSelection::PaymentStruct payStruct(recipients, 0, 10.0f, 0);

   std::vector<UTXO> v1{old}, v2{recent};
   CoinSelection::UtxoSelection selOld(v1), selRecent(v2);
   auto scoreOld = CoinSelection::SelectionScoring::computeScore(
      selOld, payStruct, topHeight);
   auto scoreRecent = CoinSelection::SelectionScoring::computeScore(
      selRecent, payStruct, topHeight);
   EXPECT_GT(scoreOld, scoreRecent);
}

////////////////////////////////////////////////////////////////////////////////
////////////////////////////////////////////////////////////////////////////////
////////////////////////////////////////////////////////////////////////////////
class SignerTest : public ::testing::Test
{
protected:
   void initBDM(void)
   {
      DBTestUtils::init();
      theBDMt_ = new BlockDataManagerThread();
      iface_ = theBDMt_->bdm()->getIFace();

      auto nodePtr = std::dynamic_pointer_cast<NodeUnitTest>(
         Config::NetworkSettings::bitcoinNodes().first);
      nodePtr->setBDM(theBDMt_->bdm());
      clients_ = new Clients(theBDMt_->bdm());
   }

   /////////////////////////////////////////////////////////////////////////////
   void SetUp() override
   {
      LOGDISABLESTDOUT();
      ghash_ = READHEX(MAINNET_GENESIS_HASH_HEX);
      gentx_ = READHEX(MAINNET_GENESIS_TX_HASH_HEX);
      zeros_ = READHEX("00000000");

      FileUtils::removeDirectory(blkdir_);
      FileUtils::removeDirectory(homedir_);
      FileUtils::removeDirectory(ldbdir_);

      FileUtils::createDirectory(blkdir_ / "blocks");
      FileUtils::createDirectory(homedir_);
      FileUtils::createDirectory(ldbdir_);

      Config::DBSettings::setServiceType(SERVICE_UNITTEST);

      // Put the first 5 blocks into the blkdir
      blk0dat_ = FileUtils::getBlkFilename(blkdir_ / "blocks", 0);
      TestUtils::setBlocks({ "0", "1", "2", "3", "4", "5" }, blk0dat_);

      Config::parseArgs({
         "--datadir=./fakehomedir",
         "--dbdir=./ldbtestdir",
         "--satoshi-datadir=./blkfiletest",
         "--public",
         "--db-type=DB_BARE",
         "--thread-count=3",
         "--public" },
         Config::ProcessType::DB);

      wallet1id = "wallet1";
      wallet2id = "wallet2";
      LB1ID = TestChain::lb1B58ID;
      LB2ID = TestChain::lb2B58ID;
   }

   /////////////////////////////////////////////////////////////////////////////
   void TearDown() override
   {
      if (clients_ != nullptr) {
         clients_->shutdown();
      }
      theBDMt_->shutdown();

      delete clients_;
      delete theBDMt_;

      theBDMt_ = nullptr;
      clients_ = nullptr;

      FileUtils::removeDirectory(blkdir_);
      FileUtils::removeDirectory(homedir_);
      FileUtils::removeDirectory(ldbdir_);

      Config::reset();
      CLEANUP_ALL_TIMERS();
   }

   BlockDataManagerThread *theBDMt_ = nullptr;
   Clients* clients_ = nullptr;
   LMDBBlockDatabase* iface_;
   BinaryData ghash_;
   BinaryData gentx_;
   BinaryData zeros_;

   std::filesystem::path blkdir_{"./blkfiletest"sv};
   std::filesystem::path homedir_{"./fakehomedir"sv};
   std::filesystem::path ldbdir_{"./ldbtestdir"sv};
   std::filesystem::path blk0dat_;

   std::string wallet1id;
   std::string wallet2id;
   std::string LB1ID;
   std::string LB2ID;
};

////////////////////////////////////////////////////////////////////////////////
TEST_F(SignerTest, DISABLED_CheckChain_Test)
{
   //this test fails because the p2sh tx in our unit test chain are botched
   //(the input script has opcode when it should only be push data)

   BlockDataManager bdm;
   try {
      bdm.doInitialSyncOnLoad(BdmInitMode::RESUME, nullptr);
   } catch (const std::exception&) {
      //signify the failure
      EXPECT_TRUE(false);
   }
   EXPECT_EQ(bdm.getCheckedTxCount(), 20U);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(SignerTest, Signer_Test)
{
   TestUtils::setBlocks({ "0", "1", "2" }, blk0dat_);

   initBDM();
   clients_->init();
   theBDMt_->start(Config::DBSettings::initMode());
   ASSERT_EQ(theBDMt_->bdm()->waitUntilReady(5s), BDMState::Ready);
   auto bdm = theBDMt_->bdm();
   auto bdvID = DBTestUtils::registerBDV(
      clients_, Config::BitcoinSettings::getMagicBytes());

   std::vector<BinaryData> scrAddrVec {
      TestChain::scrAddrA,
      TestChain::scrAddrB,
      TestChain::scrAddrC,
      TestChain::scrAddrD,
      TestChain::scrAddrE
   };

   DBTestUtils::registerWallet(clients_, bdvID, scrAddrVec, "wallet1",
      false);
   auto bdvPtr = DBTestUtils::getBDV(clients_, bdvID);

   //wait on signals
   DBTestUtils::goOnline(clients_, bdvID);
   DBTestUtils::waitOnBDVReady(clients_, bdvID);

   //// spend 2 from wlt to scrAddrF, rest back to scrAddrA ////
   auto spendVal = 2 * COIN;
   Signer signer;

   //instantiate resolver feed overloaded object
   auto feed = std::make_shared<ResolverUtils::TestResolverFeed>();
   feed->addPrivKey(TestChain::privKeyAddrB.getRef());
   feed->addPrivKey(TestChain::privKeyAddrC.getRef());
   feed->addPrivKey(TestChain::privKeyAddrD.getRef());
   feed->addPrivKey(TestChain::privKeyAddrE.getRef());

   //get utxo list for spend value
   auto unspentVec = DBTestUtils::getUTXOsForScrAddrs(bdm, {
      TestChain::scrAddrB,
      TestChain::scrAddrC,
      TestChain::scrAddrD,
      TestChain::scrAddrE
   });

   //create script spender objects
   uint64_t total = 0;
   for (auto& utxo : unspentVec) {
      total += utxo.getAmount();
      signer.addSpender(getSpenderPtr(utxo));
   }

   //add spend to addr F, use P2PKH
   auto recipientF = std::make_shared<Recipient_P2PKH>(
      TestChain::scrAddrF.getSliceCopy(1, 20), spendVal);
   signer.addRecipient(recipientF);

   if (total > spendVal) {
      //deal with change, no fee
      auto changeVal = total - spendVal;
      auto recipientA = std::make_shared<Recipient_P2PKH>(
         TestChain::scrAddrA.getSliceCopy(1, 20), changeVal);
      signer.addRecipient(recipientA);
   }

   signer.setFeed(feed);
   signer.sign();
   EXPECT_TRUE(signer.verify());
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(SignerTest, SpendTest_SizeEstimates)
{
   TestUtils::setBlocks({ "0", "1", "2", "3" }, blk0dat_);

   initBDM();
   clients_->init();
   theBDMt_->start(Config::DBSettings::initMode());
   ASSERT_EQ(theBDMt_->bdm()->waitUntilReady(5s), BDMState::Ready);
   auto bdvID = DBTestUtils::registerBDV(
      clients_, Config::BitcoinSettings::getMagicBytes());

   std::vector<BinaryData> scrAddrVec {
      TestChain::scrAddrA,
      TestChain::scrAddrB,
      TestChain::scrAddrC,
      TestChain::scrAddrD,
      TestChain::scrAddrE
   };

   //// create assetWlt ////
   Wallets::IO::CreateWalletParams params{
      homedir_,
      Passphrase::SetNew{1ms, 0, {}},
      Passphrase::SetNew{1ms, 0, {}},
      nullptr, 5
   };

   std::unique_ptr<Seeds::ClearTextSeed> seed(
      new Seeds::ClearTextSeed_Armory());
   auto assetWlt = Wallets::AssetWallet_Single::createFromSeed(
      std::move(seed), params);

   //register with db
   std::vector<BinaryData> addrVec;

   auto hashSet = assetWlt->getAddrHashSet();
   std::vector<BinaryData> hashVec;
   hashVec.insert(hashVec.begin(), hashSet.begin(), hashSet.end());

   DBTestUtils::registerWallet(clients_, bdvID, hashVec, assetWlt->getID(),
      false);
   DBTestUtils::registerWallet(clients_, bdvID, scrAddrVec, "wallet1",
      false);
   auto bdvPtr = DBTestUtils::getBDV(clients_, bdvID);

   //wait on signals
   DBTestUtils::goOnline(clients_, bdvID);
   DBTestUtils::waitOnBDVReady(clients_, bdvID);

   //check balances
   auto bdm = theBDMt_->bdm();
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 30 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 55 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 5  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 30 * COIN);

   //check new wallet balances
   for (const auto& scripthash : hashSet) {
      EXPECT_EQ(DBTestUtils::getScrAddrBalance(scripthash, bdm), 0 * COIN);
   }

   {
      ////spend 27 from wlt to assetWlt's first 2 unused addresses
      ////send rest back to scrAddrA

      auto spendVal = 27 * COIN;
      Signer signer;

      //instantiate resolver feed overloaded object
      auto feed = std::make_shared<ResolverUtils::TestResolverFeed>();
      feed->addPrivKey(TestChain::privKeyAddrB.getRef());
      feed->addPrivKey(TestChain::privKeyAddrC.getRef());
      feed->addPrivKey(TestChain::privKeyAddrD.getRef());
      feed->addPrivKey(TestChain::privKeyAddrE.getRef());

      //get utxo list for spend value
      auto unspentVec = DBTestUtils::getUTXOsForScrAddrs(bdm, {
         TestChain::scrAddrB,
         TestChain::scrAddrC,
         TestChain::scrAddrD,
         TestChain::scrAddrE
      });

      std::vector<UTXO> utxoVec;
      uint64_t tval = 0;
      auto utxoIter = unspentVec.begin();
      while (utxoIter != unspentVec.end()) {
         tval += utxoIter->getAmount();
         utxoVec.push_back(*utxoIter);

         if (tval > spendVal) {
            break;
         }
         ++utxoIter;
      }

      //create script spender objects
      uint64_t total = 0;
      for (auto& utxo : utxoVec) {
         total += utxo.getAmount();
         signer.addSpender(getSpenderPtr(utxo));
      }

      //spend 12 to first address
      auto addr0 = assetWlt->getNewAddress();
      signer.addRecipient(addr0->getRecipient(12 * COIN));
      addrVec.push_back(addr0->getPrefixedHash());

      //spend 15 to addr 1, use P2PKH
      auto addr1 = assetWlt->getNewAddress();
      signer.addRecipient(addr1->getRecipient(15 * COIN));
      addrVec.push_back(addr1->getPrefixedHash());

      if (total > spendVal) {
         //deal with change, no fee
         auto changeVal = total - spendVal;
         auto addr2 = assetWlt->getNewChangeAddress();
         signer.addRecipient(addr2->getRecipient(changeVal));
         addrVec.push_back(addr2->getPrefixedHash());
      }

      //add op_return output for coverage
      auto opreturn_msg = BinaryData::fromString("testing op_return"sv);
      signer.addRecipient(std::make_shared<Recipient_OPRETURN>(
         opreturn_msg));

      //sign, verify then broadcast
      signer.setFeed(feed);
      signer.sign();
      EXPECT_TRUE(signer.verify());

      DBTestUtils::ZcVector zcVec;
      zcVec.push_back(signer.serializeSignedTx(), 14000000);

      DBTestUtils::pushNewZc(theBDMt_, zcVec);
      DBTestUtils::waitOnNewZcSignal(clients_, bdvID);
   }

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 30 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 55 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 5  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 0  * COIN);

   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[0], bdm), 12 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[1], bdm), 15 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[2], bdm),  3 * COIN);

   uint64_t feeVal = 0;
   {
      ////spend 18 back to scrAddrB, with change to addr[2]

      auto spendVal = 18 * COIN;
      Signer signer2;

      auto getUtxos = [bdm, &addrVec](uint64_t)->std::vector<UTXO>
      {
         auto unspentVec = DBTestUtils::getZCUTXOs(bdm, {
            addrVec[0], addrVec[1], addrVec[2]
         });
         std::vector<UTXO> utxoVec;
         for (auto& unspentTxo : unspentVec) {
            UTXO entry(unspentTxo.amount, unspentTxo.txHeight,
               unspentTxo.txIndex, unspentTxo.txOutIndex,
               std::move(unspentTxo.txHash),
               std::move(unspentTxo.script));
            utxoVec.emplace_back(entry);
         }
         return utxoVec;
      };

      //auto addrBook = dbAssetWlt->createAddressBook();
      auto topBlock = theBDMt_->bdm()->blockchain()->top()->getBlockHeight();
      CoinSelection::CoinSelectionInstance csi(assetWlt, getUtxos,
         {}, 30 * COIN, topBlock);

      //spend 18 to addr B, use P2PKH
      csi.addRecipient(TestChain::scrAddrB, spendVal);

      float desiredFeeByte = 200.0f;
      csi.selectUTXOs(0, desiredFeeByte, 0);
      auto utxoSelect = csi.getUtxoSelection();

      //create feed from asset wallet
      auto assetFeed = std::make_shared<ResolverFeed_AssetWalletSingle>(
         assetWlt);

      //create spenders
      uint64_t total = 0;
      for (auto& utxo : utxoSelect) {
         total += utxo.getAmount();
         signer2.addSpender(std::make_shared<ScriptSpender>(utxo));
      }

      //add recipients to signer
      auto& csRecipients = csi.getRecipients();
      for (const auto& group : csRecipients) {
         for (const auto& recipient : group.second) {
            signer2.addRecipient(recipient, group.first);
         }
      }

      if (total > spendVal) {
         //deal with change
         auto changeVal = total - spendVal - csi.getFlatFee();
         feeVal = csi.getFlatFee();
         auto addr3 = assetWlt->getNewChangeAddress(
            AddressEntryType(AddressEntryType::P2WPKH | AddressEntryType::P2SH));
         signer2.addRecipient(addr3->getRecipient(changeVal));
         addrVec.push_back(addr3->getPrefixedHash());
      }

      //sign, verify & broadcast
      {
         auto lock = assetWlt->lockDecryptedContainer({});
         signer2.setFeed(assetFeed);
         signer2.sign();
      }

      EXPECT_TRUE(signer2.verify());

      DBTestUtils::ZcVector zcVec2;
      auto txref = signer2.serializeSignedTx();

      //size estimate should not deviate from the signed tx size by more than 4 bytes
      //per input (DER sig size variance)
      EXPECT_TRUE(csi.getSizeEstimate() < txref.getSize() + utxoSelect.size() * 2);
      EXPECT_TRUE(csi.getSizeEstimate() > txref.getSize() - utxoSelect.size() * 2);
      zcVec2.push_back(signer2.serializeSignedTx(), 15000000);

      //check fee/byte matches tx size
      auto totalFee = total - zcVec2.zcVec_[0].first.getSumOfOutputs();
      EXPECT_EQ(totalFee, csi.getFlatFee());
      float fee_byte = float(totalFee) / float(zcVec2.zcVec_[0].first.getTxWeight());
      auto fee_byte_diff = fee_byte - desiredFeeByte;

      EXPECT_TRUE(fee_byte_diff < 2.0f);
      EXPECT_TRUE(fee_byte_diff > -2.0f);

      DBTestUtils::pushNewZc(theBDMt_, zcVec2);
      DBTestUtils::waitOnNewZcSignal(clients_, bdvID);
   }

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 48 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 55 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 5  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 0  * COIN);

   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[0], bdm), 0 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[1], bdm), 0 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[2], bdm), 3 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[3], bdm), 9 * COIN - feeVal);

   uint64_t feeVal2;
   {
      ////spend 18 back to scrAddrB, with change to addr[2]

      Signer signer3;
      signer3.setFlags(SCRIPT_VERIFY_SEGWIT);

      auto getUtxos = [bdm, &addrVec](uint64_t)->std::vector<UTXO>
      {
         auto unspentVec = DBTestUtils::getZCUTXOs(bdm, {
            addrVec[0], addrVec[1], addrVec[2], addrVec[3]
         });

         std::vector<UTXO> utxoVec;
         for (auto& unspentTxo : unspentVec) {
            UTXO entry(unspentTxo.amount, unspentTxo.txHeight,
               unspentTxo.txIndex, unspentTxo.txOutIndex,
               std::move(unspentTxo.txHash),
               std::move(unspentTxo.script));
            utxoVec.emplace_back(entry);
         }
         return utxoVec;
      };

      auto unconfBal = 12 * COIN - feeVal;
      auto topBlock = theBDMt_->bdm()->blockchain()->top()->getBlockHeight();
      CoinSelection::CoinSelectionInstance csi(assetWlt, getUtxos,
         {}, unconfBal, topBlock);

      //have to add the recipient with 0 val for MAX fee estimate
      float desiredFeeByte = 200.0f;
      auto recipientID = csi.addRecipient(TestChain::scrAddrD, 0);
      feeVal2 = csi.getFeeForMaxVal(desiredFeeByte);
      auto spendVal = unconfBal - feeVal2;

      //spend 18 to addr D, use P2PKH
      csi.updateRecipient(recipientID, TestChain::scrAddrD, spendVal);

      csi.selectUTXOs(0, desiredFeeByte, 0);
      auto utxoSelect = csi.getUtxoSelection();

      //create feed from asset wallet
      auto assetFeed = std::make_shared<ResolverFeed_AssetWalletSingle>(assetWlt);

      //create spenders
      uint64_t total = 0;
      for (auto& utxo : utxoSelect) {
         total += utxo.getAmount();
         signer3.addSpender(std::make_shared<ScriptSpender>(utxo));
      }

      //add recipients to signer
      auto& csRecipients = csi.getRecipients();
      for (const auto& group : csRecipients) {
         for (const auto& recipient : group.second) {
            signer3.addRecipient(recipient, group.first);
         }
      }
      EXPECT_EQ(total, spendVal + feeVal2);

      //sign, verify & broadcast
      {
         auto lock = assetWlt->lockDecryptedContainer({});
         signer3.setFeed(assetFeed);
         signer3.sign();
      }
      EXPECT_TRUE(signer3.verify());

      DBTestUtils::ZcVector zcVec2;
      auto txref = signer3.serializeSignedTx();

      //size estimate should not deviate from the signed tx size by more than 4 bytes
      //per input (DER sig size variance)
      EXPECT_TRUE(csi.getSizeEstimate() < txref.getSize() + utxoSelect.size() * 2);
      EXPECT_TRUE(csi.getSizeEstimate() > txref.getSize() - utxoSelect.size() * 2);

      zcVec2.push_back(signer3.serializeSignedTx(), 15000000);

      //check fee/byte matches tx size
      auto totalFee = total - zcVec2.zcVec_[0].first.getSumOfOutputs();
      EXPECT_EQ(totalFee, csi.getFlatFee());
      float fee_byte = float(totalFee) / float(zcVec2.zcVec_[0].first.getTxWeight());
      auto fee_byte_diff = fee_byte - desiredFeeByte;

      EXPECT_TRUE(fee_byte_diff < 2.0f);
      EXPECT_TRUE(fee_byte_diff > -2.0f);

      DBTestUtils::pushNewZc(theBDMt_, zcVec2);
      DBTestUtils::waitOnNewZcSignal(clients_, bdvID);
   }

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 48 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 55 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 17 * COIN - feeVal - feeVal2);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 0  * COIN);

   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[0], bdm), 0 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[1], bdm), 0 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[2], bdm), 0 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[3], bdm), 0 * COIN);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(SignerTest, SpendTest_SizeEstimates_P2SH_P2PK)
{
   TestUtils::setBlocks({ "0", "1", "2", "3" }, blk0dat_);

   initBDM();
   clients_->init();
   theBDMt_->start(Config::DBSettings::initMode());
   ASSERT_EQ(theBDMt_->bdm()->waitUntilReady(5s), BDMState::Ready);
   auto bdvID = DBTestUtils::registerBDV(
      clients_, Config::BitcoinSettings::getMagicBytes());

   std::vector<BinaryData> scrAddrVec {
      TestChain::scrAddrA,
      TestChain::scrAddrB,
      TestChain::scrAddrC,
      TestChain::scrAddrD,
      TestChain::scrAddrE
   };

   //// create assetWlt ////
   Wallets::IO::CreateWalletParams params{
      homedir_,
      Passphrase::SetNew{1ms, 0, {}},
      Passphrase::SetNew{1ms, 0, {}},
      nullptr, 5
   };

   std::unique_ptr<Seeds::ClearTextSeed> seed(
      new Seeds::ClearTextSeed_Armory());
   auto assetWlt = Wallets::AssetWallet_Single::createFromSeed(
      std::move(seed), params);

   //register with db
   std::vector<BinaryData> addrVec;

   auto hashSet = assetWlt->getAddrHashSet();
   std::vector<BinaryData> hashVec;
   hashVec.insert(hashVec.begin(), hashSet.begin(), hashSet.end());

   DBTestUtils::registerWallet(clients_, bdvID, hashVec, assetWlt->getID(),
      false);
   DBTestUtils::registerWallet(clients_, bdvID, scrAddrVec, "wallet1",
      false);

   //wait on signals
   DBTestUtils::goOnline(clients_, bdvID);
   DBTestUtils::waitOnBDVReady(clients_, bdvID);
   auto bdm = theBDMt_->bdm();

   {
      ////spend 27 from wlt to 2 nested P2PK addresses of assetWlt

      auto spendVal = 27 * COIN;
      Signer signer;

      //instantiate resolver feed overloaded object
      auto feed = std::make_shared<ResolverUtils::TestResolverFeed>();
      feed->addPrivKey(TestChain::privKeyAddrB.getRef());
      feed->addPrivKey(TestChain::privKeyAddrC.getRef());
      feed->addPrivKey(TestChain::privKeyAddrD.getRef());
      feed->addPrivKey(TestChain::privKeyAddrE.getRef());

      //get utxo list for spend value
      auto unspentVec = DBTestUtils::getUTXOsForScrAddrs(bdm, {
         TestChain::scrAddrB,
         TestChain::scrAddrC,
         TestChain::scrAddrD,
         TestChain::scrAddrE
      });

      std::vector<UTXO> utxoVec;
      uint64_t tval = 0;
      auto utxoIter = unspentVec.begin();
      while (utxoIter != unspentVec.end()) {
         tval += utxoIter->getAmount();
         utxoVec.push_back(*utxoIter);

         if (tval > spendVal) {
            break;
         }
         ++utxoIter;
      }

      //create script spender objects
      uint64_t total = 0;
      for (auto& utxo : utxoVec) {
         total += utxo.getAmount();
         signer.addSpender(getSpenderPtr(utxo));
      }

      //spend 12 to first address, nested P2PK
      auto addr0 = assetWlt->getNewAddress(
         AddressEntryType(AddressEntryType::P2PK | AddressEntryType::P2SH));
      signer.addRecipient(addr0->getRecipient(12 * COIN));
      addrVec.push_back(addr0->getPrefixedHash());

      //spend 15 to addr 1, nested P2PK
      auto addr1 = assetWlt->getNewAddress(
         AddressEntryType(AddressEntryType::P2PK | AddressEntryType::P2SH));
      signer.addRecipient(addr1->getRecipient(15 * COIN));
      addrVec.push_back(addr1->getPrefixedHash());

      if (total > spendVal) {
         //deal with change, no fee
         auto changeVal = total - spendVal;
         auto addr2 = assetWlt->getNewChangeAddress();
         signer.addRecipient(addr2->getRecipient(changeVal));
         addrVec.push_back(addr2->getPrefixedHash());
      }

      //sign, verify then broadcast
      signer.setFeed(feed);
      signer.sign();
      EXPECT_TRUE(signer.verify());

      DBTestUtils::ZcVector zcVec;
      zcVec.push_back(signer.serializeSignedTx(), 14000000);

      DBTestUtils::pushNewZc(theBDMt_, zcVec);
      DBTestUtils::waitOnNewZcSignal(clients_, bdvID);
   }

   {
      ////spend 18 from them, the size estimate should match the signed tx

      auto spendVal = 18 * COIN;
      Signer signer2;

      auto getUtxos = [bdm, &addrVec](uint64_t)->std::vector<UTXO>
      {
         auto unspentVec = DBTestUtils::getZCUTXOs(bdm, {
            addrVec[0], addrVec[1]
         });
         std::vector<UTXO> utxoVec;
         for (auto& unspentTxo : unspentVec) {
            UTXO entry(unspentTxo.amount, unspentTxo.txHeight,
               unspentTxo.txIndex, unspentTxo.txOutIndex,
               std::move(unspentTxo.txHash),
               std::move(unspentTxo.script));
            utxoVec.emplace_back(entry);
         }
         return utxoVec;
      };

      auto topBlock = theBDMt_->bdm()->blockchain()->top()->getBlockHeight();
      CoinSelection::CoinSelectionInstance csi(assetWlt, getUtxos,
         {}, 30 * COIN, topBlock);

      //spend 18 to addr B, use P2PKH
      csi.addRecipient(TestChain::scrAddrB, spendVal);

      float desiredFeeByte = 200.0f;
      csi.selectUTXOs(0, desiredFeeByte, 0);
      auto utxoSelect = csi.getUtxoSelection();
      ASSERT_EQ(utxoSelect.size(), 2ULL);

      //create feed from asset wallet
      auto assetFeed = std::make_shared<ResolverFeed_AssetWalletSingle>(
         assetWlt);

      //create spenders
      uint64_t total = 0;
      for (auto& utxo : utxoSelect) {
         total += utxo.getAmount();
         signer2.addSpender(std::make_shared<ScriptSpender>(utxo));
      }

      //add recipients to signer
      auto& csRecipients = csi.getRecipients();
      for (const auto& group : csRecipients) {
         for (const auto& recipient : group.second) {
            signer2.addRecipient(recipient, group.first);
         }
      }

      if (total > spendVal) {
         //deal with change
         auto changeVal = total - spendVal - csi.getFlatFee();
         auto addr3 = assetWlt->getNewChangeAddress(
            AddressEntryType(AddressEntryType::P2WPKH | AddressEntryType::P2SH));
         signer2.addRecipient(addr3->getRecipient(changeVal));
         addrVec.push_back(addr3->getPrefixedHash());
      }

      //sign, verify & broadcast
      {
         auto lock = assetWlt->lockDecryptedContainer({});
         signer2.setFeed(assetFeed);
         signer2.sign();
      }

      EXPECT_TRUE(signer2.verify());

      DBTestUtils::ZcVector zcVec2;
      auto txref = signer2.serializeSignedTx();

      //the signed tx can be a few bytes smaller than the estimate,
      //depending on the signature sizes (DER)
      EXPECT_GE(csi.getSizeEstimate(), txref.getSize());
      EXPECT_LE(csi.getSizeEstimate(), txref.getSize() + utxoSelect.size() * 4);
      zcVec2.push_back(signer2.serializeSignedTx(), 15000000);

      //the fee is the coin selection's
      auto totalFee = total - zcVec2.zcVec_[0].first.getSumOfOutputs();
      EXPECT_EQ(totalFee, csi.getFlatFee());
   }
}

TEST_F(SignerTest, SpendTest_P2WPKH)
{
   TestUtils::setBlocks({ "0", "1", "2", "3" }, blk0dat_);

   initBDM();
   clients_->init();
   theBDMt_->start(Config::DBSettings::initMode());
   ASSERT_EQ(theBDMt_->bdm()->waitUntilReady(5s), BDMState::Ready);
   auto bdm = theBDMt_->bdm();
   auto bdvID = DBTestUtils::registerBDV(
      clients_, Config::BitcoinSettings::getMagicBytes());

   std::vector<BinaryData> scrAddrVec {
      TestChain::scrAddrA,
      TestChain::scrAddrB,
      TestChain::scrAddrC,
      TestChain::scrAddrD,
      TestChain::scrAddrE
   };

   //// create assetWlt ////
   Wallets::IO::CreateWalletParams params{
      homedir_,
      Passphrase::SetNew{1ms, 0, {}},
      Passphrase::SetNew{1ms, 0, {}},
      nullptr, 5
   };

   std::unique_ptr<Seeds::ClearTextSeed> seed(
      new Seeds::ClearTextSeed_BIP32(
         Seeds::SeedType::BIP32_Structured));
   auto assetWlt = Wallets::AssetWallet_Single::createFromSeed(
      std::move(seed), params);

   //register with db
   std::vector<std::shared_ptr<AddressEntry>> addrVec;
   addrVec.push_back(assetWlt->getNewAddress(AddressEntryType::P2WPKH));
   addrVec.push_back(assetWlt->getNewAddress(AddressEntryType::P2WPKH));
   addrVec.push_back(assetWlt->getNewAddress(AddressEntryType::P2WPKH));

   std::vector<BinaryData> hashVec;
   for (auto addrPtr : addrVec) {
      hashVec.push_back(addrPtr->getPrefixedHash());
   }

   DBTestUtils::registerWallet(clients_, bdvID, hashVec, assetWlt->getID(),
      false);
   DBTestUtils::registerWallet(clients_, bdvID, scrAddrVec, "wallet1",
      false);
   auto bdvPtr = DBTestUtils::getBDV(clients_, bdvID);

   //wait on signals
   DBTestUtils::goOnline(clients_, bdvID);
   DBTestUtils::waitOnBDVReady(clients_, bdvID);

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 30 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 55 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 5  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 30 * COIN);

   //check new wallet balances
   for (auto& addrPtr : addrVec) {
      EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrPtr->getPrefixedHash(), bdm), 0 * COIN);
   }

   {
      ////spend 27 from wlt to assetWlt's first 2 unused addresses
      ////send rest back to scrAddrA

      auto spendVal = 27 * COIN;
      Signer signer;

      //instantiate resolver feed overloaded object
      auto feed = std::make_shared<ResolverUtils::TestResolverFeed>();
      feed->addPrivKey(TestChain::privKeyAddrB.getRef());
      feed->addPrivKey(TestChain::privKeyAddrC.getRef());
      feed->addPrivKey(TestChain::privKeyAddrD.getRef());
      feed->addPrivKey(TestChain::privKeyAddrE.getRef());

      //get utxo list for spend value
      auto unspentVec = DBTestUtils::getUTXOsForScrAddrs(bdm, {
         TestChain::scrAddrB,
         TestChain::scrAddrC,
         TestChain::scrAddrD,
         TestChain::scrAddrE
      });

      std::vector<UTXO> utxoVec;
      uint64_t tval = 0;
      auto utxoIter = unspentVec.begin();
      while (utxoIter != unspentVec.end()) {
         tval += utxoIter->getAmount();
         utxoVec.push_back(*utxoIter);

         if (tval > spendVal) {
            break;
         }
         ++utxoIter;
      }

      //create script spender objects
      uint64_t total = 0;
      for (auto& utxo : utxoVec) {
         total += utxo.getAmount();
         signer.addSpender(getSpenderPtr(utxo));
      }

      //spend 12 to addr0, use P2WPKH
      signer.addRecipient(addrVec[0]->getRecipient(12 * COIN));

      //spend 15 to addr1, use P2WPKH
      signer.addRecipient(addrVec[1]->getRecipient(15 * COIN));

      if (total > spendVal) {
         //deal with change, no fee
         auto changeVal = total - spendVal;
         auto recipientChange = std::make_shared<Recipient_P2PKH>(
            TestChain::scrAddrD.getSliceCopy(1, 20), changeVal);
         signer.addRecipient(recipientChange);
      }

      //sign, verify then broadcast
      signer.setFeed(feed);
      signer.sign();
      EXPECT_TRUE(signer.verify());

      DBTestUtils::ZcVector zcVec;
      zcVec.push_back(signer.serializeSignedTx(), 14000000);

      DBTestUtils::pushNewZc(theBDMt_, zcVec);
      DBTestUtils::waitOnNewZcSignal(clients_, bdvID);
   }

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 30 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 55 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 8  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 0  * COIN);

   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[0]->getPrefixedHash(), bdm), 12 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[1]->getPrefixedHash(), bdm), 15 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[2]->getPrefixedHash(), bdm), 0  * COIN);

   {
      ////spend 18 back to scrAddrB, with change to addr2

      auto spendVal = 18 * COIN;
      Signer signer2;
      Signer signer_nofeed;
      signer2.setFlags(SCRIPT_VERIFY_SEGWIT);

      //get utxo list for spend value
      auto unspentVec = DBTestUtils::getZCUTXOs(bdm, {
         addrVec[0]->getPrefixedHash(),
         addrVec[1]->getPrefixedHash(),
         addrVec[2]->getPrefixedHash()
      });

      //create feed from asset wallet
      auto assetFeed = std::make_shared<ResolverFeed_AssetWalletSingle>(
         assetWlt);

      //create spenders
      uint64_t total = 0;
      for (auto& utxo : unspentVec) {
         total += utxo.getAmount();
         signer2.addSpender(getSpenderPtr(utxo));
         signer_nofeed.addSpender(getSpenderPtr(utxo));
      }

      //creates outputs
      //spend 18 to scrAddrB, use P2PKH
      auto recipient2 = std::make_shared<Recipient_P2PKH>(
         TestChain::scrAddrB.getSliceCopy(1, 20), spendVal);
      signer2.addRecipient(recipient2);
      signer_nofeed.addRecipient(recipient2);

      if (total > spendVal) {
         //change to addr2, use P2WPKH
         auto changeVal = total - spendVal;
         signer2.addRecipient(addrVec[2]->getRecipient(changeVal));
         signer_nofeed.addRecipient(addrVec[2]->getRecipient(changeVal));
      }

      //grab the unsigned tx and get the tx hash from it
      Types::TxHash txHashUnsigned;
      {
         signer2.setFeed(assetFeed);
         auto unsignedTxRaw = signer2.serializeUnsignedTx();

         Tx unsignedTx(unsignedTxRaw);
         txHashUnsigned = unsignedTx.getThisHash();
      }

      auto hashFromSigner = signer2.getTxId();
      EXPECT_EQ(txHashUnsigned, hashFromSigner);

      auto hashFromUnresolvedSigner = signer_nofeed.getTxId();
      EXPECT_EQ(hashFromSigner, hashFromUnresolvedSigner);

      //sign, verify & broadcast
      {
         auto lock = assetWlt->lockDecryptedContainer({});
         signer2.sign();
      }
      EXPECT_TRUE(signer2.verify());

      DBTestUtils::ZcVector zcVec2;
      auto signedTxRaw = signer2.serializeSignedTx();
      zcVec2.push_back(signedTxRaw, 15000000);

      Tx signedTx(signedTxRaw);
      EXPECT_EQ(signedTx.getThisHash(), txHashUnsigned);

      DBTestUtils::pushNewZc(theBDMt_, zcVec2);
      DBTestUtils::waitOnNewZcSignal(clients_, bdvID);
   }

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 48 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 55 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 8  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 0  * COIN);

   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[0]->getPrefixedHash(), bdm), 0 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[1]->getPrefixedHash(), bdm), 0 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[2]->getPrefixedHash(), bdm), 9 * COIN);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(SignerTest, SpendTest_MixedInputTypes)
{
   TestUtils::setBlocks({ "0", "1", "2", "3" }, blk0dat_);

   initBDM();
   clients_->init();
   theBDMt_->start(Config::DBSettings::initMode());
   ASSERT_EQ(theBDMt_->bdm()->waitUntilReady(5s), BDMState::Ready);
   auto bdm = theBDMt_->bdm();
   auto bdvID = DBTestUtils::registerBDV(
      clients_, Config::BitcoinSettings::getMagicBytes());

   std::vector<BinaryData> scrAddrVec {
      TestChain::scrAddrA,
      TestChain::scrAddrB,
      TestChain::scrAddrC,
      TestChain::scrAddrD,
      TestChain::scrAddrE
   };

   //// create assetWlt ////
   Wallets::IO::CreateWalletParams params{
      homedir_,
      Passphrase::SetNew{1ms, 0, {}},
      Passphrase::SetNew{1ms, 0, {}},
      nullptr, 5
   };

   auto rawEntropy = Cryptography::PRNG::generateRandomStrong(32);
   BIP32_Node node;
   node.initFromSeed(rawEntropy);

   std::unique_ptr<Seeds::ClearTextSeed> seed(
      new Seeds::ClearTextSeed_Armory(
         rawEntropy, {}, Seeds::LegacyType::Armory200));
   auto assetWlt = Wallets::AssetWallet_Single::createFromSeed(
      std::move(seed), params);

   //add a bip32 account
   {
      auto lock = assetWlt->lockDecryptedContainer({});
      auto accTypePtr = Accounts::AccountType_BIP32::makeFromDerPaths(
         node.getThisFingerprint(), {{0x80000000, 0x80000000, 0, 1}});
      accTypePtr->setSeedRoot(node.getBase58());
      accTypePtr->setAddressLookup(5);
      accTypePtr->addAddressType(AddressEntryType::P2WPKH);
      accTypePtr->setDefaultAddressType(AddressEntryType::P2WPKH);
      assetWlt->createBIP32Account(accTypePtr);
   }

   //register with db
   std::vector<std::shared_ptr<AddressEntry>> addrVec;
   addrVec.push_back(assetWlt->getNewAddress(AddressEntryType(
      AddressEntryType::P2PKH | AddressEntryType::Uncompressed)));
   addrVec.push_back(assetWlt->getNewAddress(AddressEntryType::P2WPKH));
   addrVec.push_back(assetWlt->getNewAddress(AddressEntryType(
      AddressEntryType::P2PK | AddressEntryType::P2SH)));
   addrVec.push_back(assetWlt->getNewAddress(AddressEntryType(
      AddressEntryType::P2WPKH | AddressEntryType::P2SH)));
   addrVec.push_back(assetWlt->getNewAddress(AddressEntryType::P2WPKH));

   std::vector<BinaryData> hashVec;
   for (auto addrPtr : addrVec) {
      hashVec.push_back(addrPtr->getPrefixedHash());
   }
   DBTestUtils::registerWallet(clients_, bdvID, hashVec, assetWlt->getID(),
      false);
   DBTestUtils::registerWallet(clients_, bdvID, scrAddrVec, "wallet1",
      false);
   auto bdvPtr = DBTestUtils::getBDV(clients_, bdvID);

   //wait on signals
   DBTestUtils::goOnline(clients_, bdvID);
   DBTestUtils::waitOnBDVReady(clients_, bdvID);

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 30 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 55 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 5  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 30 * COIN);

   //check new wallet balances
   for (auto& addrPtr : addrVec) {
      EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrPtr->getPrefixedHash(), bdm), 0 * COIN);
   }

   {
      ////spend 27 from wlt to assetWlt's first 2 unused addresses
      ////send rest back to scrAddrA

      auto spendVal = 27 * COIN;
      Signer signer;

      //instantiate resolver feed overloaded object
      auto feed = std::make_shared<ResolverUtils::TestResolverFeed>();
      feed->addPrivKey(TestChain::privKeyAddrB.getRef());
      feed->addPrivKey(TestChain::privKeyAddrC.getRef());
      feed->addPrivKey(TestChain::privKeyAddrD.getRef());
      feed->addPrivKey(TestChain::privKeyAddrE.getRef());

      //get utxo list for spend value
      auto unspentVec = DBTestUtils::getUTXOsForScrAddrs(bdm, {
         TestChain::scrAddrB,
         TestChain::scrAddrC,
         TestChain::scrAddrD,
         TestChain::scrAddrE
      });

      std::vector<UTXO> utxoVec;
      uint64_t tval = 0;
      auto utxoIter = unspentVec.begin();
      while (utxoIter != unspentVec.end()) {
         tval += utxoIter->getAmount();
         utxoVec.push_back(*utxoIter);

         if (tval > spendVal) {
            break;
         }
         ++utxoIter;
      }

      //create script spender objects
      uint64_t total = 0;
      for (auto& utxo : utxoVec) {
         total += utxo.getAmount();
         signer.addSpender(getSpenderPtr(utxo));
      }

      //spend 6 to addr0, uncompressed P2PKH
      signer.addRecipient(addrVec[0]->getRecipient(6* COIN));

      //spend 7 to addr1, P2WPKH
      signer.addRecipient(addrVec[1]->getRecipient(7 * COIN));

      //spend 2 to addr1, nested P2PK
      signer.addRecipient(addrVec[2]->getRecipient(2 * COIN));

      //spend 12 to addr1, nested P2WPKH
      signer.addRecipient(addrVec[3]->getRecipient(12 * COIN));

      if (total > spendVal)
      {
         //deal with change, no fee
         auto changeVal = total - spendVal;
         auto recipientChange = std::make_shared<Recipient_P2PKH>(
            TestChain::scrAddrD.getSliceCopy(1, 20), changeVal);
         signer.addRecipient(recipientChange);
      }

      //sign, verify then broadcast
      signer.setFeed(feed);
      signer.sign();
      EXPECT_TRUE(signer.verify());

      DBTestUtils::ZcVector zcVec;
      zcVec.push_back(signer.serializeSignedTx(), 14000000);

      DBTestUtils::pushNewZc(theBDMt_, zcVec);
      DBTestUtils::waitOnNewZcSignal(clients_, bdvID);
   }

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 30 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 55 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 8  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 0  * COIN);

   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[0]->getPrefixedHash(), bdm), 6  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[1]->getPrefixedHash(), bdm), 7  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[2]->getPrefixedHash(), bdm), 2  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[3]->getPrefixedHash(), bdm), 12 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[4]->getPrefixedHash(), bdm), 0  * COIN);

   {
      ////spend 18 back to scrAddrB, with change to addr2

      auto spendVal = 18 * COIN;
      Signer signer2;
      signer2.setFlags(SCRIPT_VERIFY_SEGWIT);

      //get utxo list for spend value
      auto unspentVec = DBTestUtils::getZCUTXOs(bdm, {
         addrVec[0]->getPrefixedHash(),
         addrVec[1]->getPrefixedHash(),
         addrVec[2]->getPrefixedHash(),
         addrVec[3]->getPrefixedHash(),
         addrVec[4]->getPrefixedHash()
      });

      //create feed from asset wallet
      auto assetFeed = std::make_shared<ResolverFeed_AssetWalletSingle>(
         assetWlt);

      //create spenders
      uint64_t total = 0;
      for (auto& utxo : unspentVec) {
         total += utxo.getAmount();
         signer2.addSpender(getSpenderPtr(utxo));
      }

      //creates outputs
      //spend 18 to scrAddrB, use P2PKH
      auto recipient2 = std::make_shared<Recipient_P2PKH>(
         TestChain::scrAddrB.getSliceCopy(1, 20), spendVal);
      signer2.addRecipient(recipient2);

      if (total > spendVal) {
         //change to addr2, use P2WPKH
         auto changeVal = total - spendVal;
         signer2.addRecipient(addrVec[4]->getRecipient(changeVal));
      }

      //sign, verify & broadcast
      {
         signer2.setFeed(assetFeed);
         auto lock = assetWlt->lockDecryptedContainer({});
         signer2.sign();
      }
      EXPECT_TRUE(signer2.verify());
      EXPECT_EQ(signer2.getTxInCount(), 4U);

      DBTestUtils::ZcVector zcVec2;
      auto signedTxRaw = signer2.serializeSignedTx();
      zcVec2.push_back(signedTxRaw, 15000000);

      Tx signedTx(signedTxRaw);

      DBTestUtils::pushNewZc(theBDMt_, zcVec2);
      DBTestUtils::waitOnNewZcSignal(clients_, bdvID);
   }

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 48 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 55 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 8  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 0  * COIN);

   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[0]->getPrefixedHash(), bdm), 0 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[1]->getPrefixedHash(), bdm), 0 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[2]->getPrefixedHash(), bdm), 0 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[3]->getPrefixedHash(), bdm), 0 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[4]->getPrefixedHash(), bdm), 9 * COIN);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(SignerTest, SpendTest_MultipleSigners_1of3)
{
   TestUtils::setBlocks({ "0", "1", "2", "3" }, blk0dat_);

   initBDM();
   clients_->init();
   theBDMt_->start(Config::DBSettings::initMode());
   ASSERT_EQ(theBDMt_->bdm()->waitUntilReady(5s), BDMState::Ready);
   auto bdm = theBDMt_->bdm();
   auto bdvID = DBTestUtils::registerBDV(
      clients_, Config::BitcoinSettings::getMagicBytes());

   std::vector<BinaryData> scrAddrVec {
      TestChain::scrAddrA,
      TestChain::scrAddrB,
      TestChain::scrAddrC,
      TestChain::scrAddrD,
      TestChain::scrAddrE
   };

   Wallets::IO::CreateWalletParams params{
      homedir_,
      Passphrase::SetNew{1ms, 0, {}},
      Passphrase::SetNew{1ms, 0, {}},
      nullptr, 3
   };

   //// create 3 assetWlt ////
   std::unique_ptr<Seeds::ClearTextSeed> seed1(
      new Seeds::ClearTextSeed_BIP32(
         Seeds::SeedType::BIP32_Structured));
   auto assetWlt_1 = Wallets::AssetWallet_Single::createFromSeed(
      std::move(seed1), params);

   std::unique_ptr<Seeds::ClearTextSeed> seed2(
      new Seeds::ClearTextSeed_BIP32(
         Seeds::SeedType::BIP32_Structured));
   auto assetWlt_2 = Wallets::AssetWallet_Single::createFromSeed(
      std::move(seed2), params);

   std::unique_ptr<Seeds::ClearTextSeed> seed3(
      new Seeds::ClearTextSeed_BIP32(
         Seeds::SeedType::BIP32_Structured));
   auto assetWlt_3 = Wallets::AssetWallet_Single::createFromSeed(
      std::move(seed3), params);

   //create 1-of-3 multisig asset entry from 3 different wallets
   std::map<BinaryData, std::shared_ptr<Assets::AssetEntry>> asset_single_map;

   auto accountPtr1 = assetWlt_1->getAccountForID(assetWlt_1->getMainAccountID());
   auto outerAcc1 = accountPtr1->getOuterAccount();
   auto asset1 = outerAcc1->getAssetForKey(0);
   auto wltid1_bd = assetWlt_1->getID();
   asset_single_map.emplace(BinaryData::fromString(wltid1_bd), asset1);

   auto accountPtr2 = assetWlt_2->getAccountForID(assetWlt_2->getMainAccountID());
   auto outerAcc2 = accountPtr2->getOuterAccount();
   auto asset2 = outerAcc2->getAssetForKey(0);
   auto wltid2_bd = assetWlt_2->getID();
   asset_single_map.emplace(BinaryData::fromString(wltid2_bd), asset2);

   auto accountPtr3 = assetWlt_3->getAccountForID(assetWlt_3->getMainAccountID());
   auto outerAcc3 = accountPtr3->getOuterAccount();
   auto asset3 = outerAcc3->getAssetForKey(0);
   auto wltid3_bd = assetWlt_3->getID();
   asset_single_map.emplace(BinaryData::fromString(wltid3_bd), asset3);

   auto ae_ms = std::make_shared<Assets::AssetEntry_Multisig>(
      Wallets::AssetId(0, 0, 0),
      asset_single_map, 1, 3);
   auto addr_ms_raw = std::make_shared<AddressEntry_Multisig>(ae_ms, true);
   auto addr_p2wsh = std::make_shared<AddressEntry_P2WSH>(addr_ms_raw);
   auto addr_ms = std::make_shared<AddressEntry_P2SH>(addr_p2wsh);

   //register with db
   std::vector<BinaryData> addrVec;
   addrVec.push_back(addr_ms->getPrefixedHash());

   DBTestUtils::registerWallet(clients_, bdvID, addrVec, "ms_entry",
      false);
   DBTestUtils::registerWallet(clients_, bdvID, scrAddrVec, "wallet1",
      false);
   auto bdvPtr = DBTestUtils::getBDV(clients_, bdvID);

   //wait on signals
   DBTestUtils::goOnline(clients_, bdvID);
   DBTestUtils::waitOnBDVReady(clients_, bdvID);

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 30 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 55 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 5  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 30 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[0], bdm), 0 * COIN);

   {
      ////spend 27 from wlt to ms_wlt only address
      ////send rest back to scrAddrA

      auto spendVal = 27 * COIN;
      Signer signer;

      //instantiate resolver feed overloaded object
      auto feed = std::make_shared<ResolverUtils::TestResolverFeed>();
      feed->addPrivKey(TestChain::privKeyAddrB.getRef());
      feed->addPrivKey(TestChain::privKeyAddrC.getRef());
      feed->addPrivKey(TestChain::privKeyAddrD.getRef());
      feed->addPrivKey(TestChain::privKeyAddrE.getRef());

      //get utxo list for spend value
      auto unspentVec = DBTestUtils::getUTXOsForScrAddrs(bdm, {
         TestChain::scrAddrB,
         TestChain::scrAddrC,
         TestChain::scrAddrD,
         TestChain::scrAddrE
      });

      std::vector<UTXO> utxoVec;
      uint64_t tval = 0;
      auto utxoIter = unspentVec.begin();
      while (utxoIter != unspentVec.end()) {
         tval += utxoIter->getAmount();
         utxoVec.push_back(*utxoIter);

         if (tval > spendVal) {
            break;
         }
         ++utxoIter;
      }

      //create script spender objects
      uint64_t total = 0;
      for (auto& utxo : utxoVec) {
         total += utxo.getAmount();
         signer.addSpender(getSpenderPtr(utxo));
      }

      //spend 27 nested p2wsh script hash
      signer.addRecipient(addr_ms->getRecipient(27 * COIN));

      if (total > spendVal) {
         //change to scrAddrD, no fee
         auto changeVal = total - spendVal;
         auto recipientChange = std::make_shared<Recipient_P2PKH>(
            TestChain::scrAddrD.getSliceCopy(1, 20), changeVal);
         signer.addRecipient(recipientChange);
      }

      //add op_return output for coverage
      auto opreturn_msg = BinaryData::fromString("testing op_return 0123"sv);
      signer.addRecipient(std::make_shared<Recipient_OPRETURN>(
         opreturn_msg));

      //sign, verify then broadcast
      signer.setFeed(feed);
      signer.sign();
      EXPECT_TRUE(signer.verify());

      DBTestUtils::ZcVector zcVec;
      zcVec.push_back(signer.serializeSignedTx(), 14000000);

      DBTestUtils::pushNewZc(theBDMt_, zcVec);
      DBTestUtils::waitOnNewZcSignal(clients_, bdvID);
   }

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 30 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 55 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 8  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 0  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[0], bdm), 27 * COIN);

   //lambda to sign with each wallet
   auto signPerWallet = [&](
      std::shared_ptr<Wallets::AssetWallet_Single> wltPtr,
      BinaryData& unsignedHash)->BinaryData
   {
      ////spend 18 back to scrAddrB, with change to self

      auto spendVal = 18 * COIN;
      Signer signer2;
      signer2.setFlags(SCRIPT_VERIFY_SEGWIT);

      //get utxo list for spend value
      auto unspentVec = DBTestUtils::getZCUTXOs(bdm, {addrVec[0]});

      //create feed from asset wallet
      auto feed = std::make_shared<ResolverFeed_AssetWalletSingle_ForMultisig>(
         wltPtr);
      auto assetFeed = std::make_shared<ResolverUtils::CustomFeed>(addr_ms, feed);

      //create spenders
      uint64_t total = 0;
      for (auto& utxo : unspentVec) {
         total += utxo.getAmount();
         signer2.addSpender(getSpenderPtr(utxo));
      }

      //creates outputs
      //spend 18 to addr 0, use P2PKH
      auto recipient2 = std::make_shared<Recipient_P2PKH>(
         TestChain::scrAddrB.getSliceCopy(1, 20), spendVal);
      signer2.addRecipient(recipient2);

      if (total > spendVal) {
         //deal with change, no fee
         auto changeVal = total - spendVal;
         signer2.addRecipient(addr_ms->getRecipient(changeVal));
      }

      //add op_return output for coverage
      auto opreturn_msg = BinaryData::fromString("testing op_return 0123"sv);
      signer2.addRecipient(std::make_shared<Recipient_OPRETURN>(
         opreturn_msg));

      {
         signer2.setFeed(assetFeed);
         auto hash = signer2.getTxId();
         auto unsignedTx = signer2.serializeUnsignedTx();
         Tx tx(unsignedTx);
         unsignedHash = tx.getThisHash();
         EXPECT_EQ(unsignedHash, hash);
      }

      //sign, verify & return signed tx
      {
         auto lock = wltPtr->lockDecryptedContainer({});
         signer2.sign();
      }
      EXPECT_TRUE(signer2.verify());

      return signer2.serializeSignedTx();
   };

   //call lambda with each wallet
   Types::TxHash unsignedHash1, unsignedHash2, unsignedHash3;
   auto tx1 = signPerWallet(assetWlt_1, unsignedHash1);
   auto tx2 = signPerWallet(assetWlt_2, unsignedHash2);
   auto tx3 = signPerWallet(assetWlt_3, unsignedHash3);

   {
      Tx tx_1(tx1);
      EXPECT_EQ(tx_1.getThisHash(), unsignedHash1);
      
      Tx tx_2(tx2);
      EXPECT_EQ(tx_2.getThisHash(), unsignedHash2);
      
      Tx tx_3(tx3);
      EXPECT_EQ(tx_3.getThisHash(), unsignedHash3);
   }

   //broadcast the last one
   DBTestUtils::ZcVector zcVec;
   zcVec.push_back(tx3, 15000000);

   DBTestUtils::pushNewZc(theBDMt_, zcVec);
   DBTestUtils::waitOnNewZcSignal(clients_, bdvID);

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 48 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 55 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 8  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 0  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[0], bdm), 9 * COIN);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(SignerTest, SpendTest_MultipleSigners_2of3_NativeP2WSH)
{
   TestUtils::setBlocks({ "0", "1", "2", "3" }, blk0dat_);

   initBDM();
   clients_->init();
   theBDMt_->start(Config::DBSettings::initMode());
   ASSERT_EQ(theBDMt_->bdm()->waitUntilReady(5s), BDMState::Ready);
   auto bdm = theBDMt_->bdm();
   auto bdvID = DBTestUtils::registerBDV(
      clients_, Config::BitcoinSettings::getMagicBytes());

   std::vector<BinaryData> scrAddrVec {
      TestChain::scrAddrA,
      TestChain::scrAddrB,
      TestChain::scrAddrC,
      TestChain::scrAddrD,
      TestChain::scrAddrE
   };

   Wallets::IO::CreateWalletParams params{
      homedir_,
      Passphrase::SetNew{1ms, 0, {}},
      Passphrase::SetNew{1ms, 0, {}},
      nullptr, 3
   };

   //// create 3 assetWlt ////
   std::unique_ptr<Seeds::ClearTextSeed> seed1(
      new Seeds::ClearTextSeed_BIP32(
         Seeds::SeedType::BIP32_Structured));
   auto assetWlt_1 = Wallets::AssetWallet_Single::createFromSeed(
      std::move(seed1), params);

   std::unique_ptr<Seeds::ClearTextSeed> seed2(
      new Seeds::ClearTextSeed_BIP32(
         Seeds::SeedType::BIP32_Structured));
   auto assetWlt_2 = Wallets::AssetWallet_Single::createFromSeed(
      std::move(seed2), params);

   std::unique_ptr<Seeds::ClearTextSeed> seed3(
      new Seeds::ClearTextSeed_BIP32(
         Seeds::SeedType::BIP32_Structured));
   auto assetWlt_3 = Wallets::AssetWallet_Single::createFromSeed(
      std::move(seed3), params);

   //create 2-of-3 multisig asset entry from 3 different wallets
   std::map<BinaryData, std::shared_ptr<Assets::AssetEntry>> asset_single_map;

   auto accountPtr1 = assetWlt_1->getAccountForID(assetWlt_1->getMainAccountID());
   auto outerAcc1 = accountPtr1->getOuterAccount();
   auto asset1 = outerAcc1->getAssetForKey(0);
   auto wltid1_bd = assetWlt_1->getID();
   asset_single_map.emplace(BinaryData::fromString(wltid1_bd), asset1);

   auto accountPtr2 = assetWlt_2->getAccountForID(assetWlt_2->getMainAccountID());
   auto outerAcc2 = accountPtr2->getOuterAccount();
   auto asset2 = outerAcc2->getAssetForKey(0);
   auto wltid2_bd = assetWlt_2->getID();
   asset_single_map.emplace(BinaryData::fromString(wltid2_bd), asset2);

   auto asset4_singlesig = assetWlt_2->getNewAddress();

   auto accountPtr3 = assetWlt_3->getAccountForID(assetWlt_3->getMainAccountID());
   auto outerAcc3 = accountPtr3->getOuterAccount();
   auto asset3 = outerAcc3->getAssetForKey(0);
   auto wltid3_bd = assetWlt_3->getID();
   asset_single_map.emplace(BinaryData::fromString(wltid3_bd), asset3);

   auto ae_ms = std::make_shared<Assets::AssetEntry_Multisig>(
      Wallets::AssetId::getRootAssetId(),
      asset_single_map, 2, 3);
   auto addr_ms_raw = std::make_shared<AddressEntry_Multisig>(ae_ms, true);
   auto addr_p2wsh = std::make_shared<AddressEntry_P2WSH>(addr_ms_raw);

   //register with db
   std::vector<BinaryData> addrVec;
   addrVec.push_back(addr_p2wsh->getPrefixedHash());

   std::vector<BinaryData> addrVec_singleSig;
   auto addrSet = assetWlt_2->getAddrHashSet();
   for (auto& addr : addrSet) {
      addrVec_singleSig.push_back(addr);
   }
   DBTestUtils::registerWallet(clients_, bdvID, addrVec, "ms_entry",
      false);
   DBTestUtils::registerWallet(clients_, bdvID, scrAddrVec, "wallet1",
      false);
   DBTestUtils::registerWallet(clients_, bdvID, addrVec_singleSig, assetWlt_2->getID(),
      false);
   auto bdvPtr = DBTestUtils::getBDV(clients_, bdvID);

   //wait on signals
   DBTestUtils::goOnline(clients_, bdvID);
   DBTestUtils::waitOnBDVReady(clients_, bdvID);

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 30 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 55 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 5  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 30 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[0], bdm), 0 * COIN);

   {
      ////spend 27 from wlt to ms_wlt only address
      ////send rest back to scrAddrA

      auto spendVal = 27 * COIN;
      Signer signer;

      //instantiate resolver feed overloaded object
      auto feed = std::make_shared<ResolverUtils::TestResolverFeed>();
      feed->addPrivKey(TestChain::privKeyAddrB.getRef());
      feed->addPrivKey(TestChain::privKeyAddrC.getRef());
      feed->addPrivKey(TestChain::privKeyAddrD.getRef());
      feed->addPrivKey(TestChain::privKeyAddrE.getRef());

      //get utxo list for spend value
      auto unspentVec = DBTestUtils::getUTXOsForScrAddrs(bdm, {
         TestChain::scrAddrB,
         TestChain::scrAddrC,
         TestChain::scrAddrD,
         TestChain::scrAddrE
      });

      std::vector<UTXO> utxoVec;
      uint64_t tval = 0;
      auto utxoIter = unspentVec.begin();
      while (utxoIter != unspentVec.end()) {
         tval += utxoIter->getAmount();
         utxoVec.push_back(*utxoIter);

         if (tval > spendVal) {
            break;
         }
         ++utxoIter;
      }

      //create script spender objects
      uint64_t total = 0;
      for (auto& utxo : utxoVec) {
         total += utxo.getAmount();
         signer.addSpender(getSpenderPtr(utxo));
      }

      //spend 20 to nested p2wsh script hash
      signer.addRecipient(addr_p2wsh->getRecipient(20 * COIN));

      //spend 7 to assetWlt_2
      signer.addRecipient(asset4_singlesig->getRecipient(7 * COIN));

      if (total > spendVal) {
         //change to scrAddrD, no fee
         auto changeVal = total - spendVal;
         auto recipientChange = std::make_shared<Recipient_P2PKH>(
            TestChain::scrAddrD.getSliceCopy(1, 20), changeVal);
         signer.addRecipient(recipientChange);
      }

      //sign, verify then broadcast
      signer.setFeed(feed);
      signer.sign();
      EXPECT_TRUE(signer.verify());
      auto zcHash = signer.getTxId();

      DBTestUtils::ZcVector zcVec;
      zcVec.push_back(signer.serializeSignedTx(), 14000000);

      DBTestUtils::pushNewZc(theBDMt_, zcVec);
      DBTestUtils::waitOnNewZcSignal(clients_, bdvID);

      //grab ZC from DB and verify it again
      auto zc_from_db = DBTestUtils::getTxByHash(clients_, bdvID, zcHash);
      auto raw_tx = zc_from_db.serialize();
      auto bctx = BCTX::parse(raw_tx);
      TransactionVerifier tx_verifier(*bctx, utxoVec);

      ASSERT_TRUE(tx_verifier.evaluateState().isValid());
   }

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 30 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 55 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 8  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 0  * COIN);

   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[0], bdm), 20 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(asset4_singlesig->getPrefixedHash(), bdm), 7 * COIN);

   auto spendVal = 18 * COIN;
   Signer signer2;
   signer2.setFlags(SCRIPT_VERIFY_SEGWIT);

   //get the zc utxo (ms script)
   auto unspentVec = DBTestUtils::getZCUTXOs(bdm, {addrVec[0]});
   ASSERT_EQ(unspentVec.size(), 1ULL);

   auto unspentVec_singleSig = DBTestUtils::getZCUTXOs(bdm, {asset4_singlesig->getPrefixedHash()});
   ASSERT_EQ(unspentVec_singleSig.size(), 1ULL);

   unspentVec.insert(unspentVec.end(),
      unspentVec_singleSig.begin(), unspentVec_singleSig.end());

   //create feed from asset wallet 1
   auto feed_ms = std::make_shared<ResolverFeed_AssetWalletSingle_ForMultisig>(
      assetWlt_1);
   auto assetFeed = std::make_shared<ResolverUtils::CustomFeed>(
      addr_p2wsh, feed_ms);

   //create spenders
   uint64_t total = 0;
   for (auto& utxo : unspentVec) {
      total += utxo.getAmount();
      signer2.addSpender(getSpenderPtr(utxo));
   }

   //creates outputs
   //spend 18 to addr 0, use P2PKH
   auto recipient2 = std::make_shared<Recipient_P2PKH>(
      TestChain::scrAddrB.getSliceCopy(1, 20), spendVal);
   signer2.addRecipient(recipient2);

   if (total > spendVal) {
      //deal with change, no fee
      auto changeVal = total - spendVal;
      signer2.addRecipient(addr_p2wsh->getRecipient(changeVal));
   }

   //sign, verify & return signed tx
   signer2.setFeed(assetFeed);
   signer2.resolvePublicData();
   auto&& signerState = signer2.evaluateSignedState();

   {
      EXPECT_EQ(signerState.getEvalMapSize(), 2U);

      const auto& txinEval = signerState.getSignedStateForInput(0);
      const auto& pubkeyMap = txinEval.getPubKeyMap();
      EXPECT_EQ(pubkeyMap.size(), 3ULL);
      for (auto& pubkeyState : pubkeyMap)
         EXPECT_FALSE(pubkeyState.second);

      const auto& txinEval2 = signerState.getSignedStateForInput(1);
      const auto& pubkeyMap_2 = txinEval2.getPubKeyMap();
      EXPECT_EQ(pubkeyMap_2.size(), 0ULL);
   }

   {
      auto lock = assetWlt_1->lockDecryptedContainer({});
      signer2.sign();
   }

   EXPECT_FALSE(signer2.verify());

   {
      //signer state with 1 sig
      EXPECT_FALSE(signer2.isSigned());
      signerState = signer2.evaluateSignedState();

      EXPECT_EQ(signerState.getEvalMapSize(), 2U);

      auto&& txinEval = signerState.getSignedStateForInput(0);
      EXPECT_EQ(txinEval.getSigCount(), 1U);

      auto asset_single = std::dynamic_pointer_cast<Assets::AssetEntry_Single>(
         asset1);
      ASSERT_NE(asset_single, nullptr);
      ASSERT_TRUE(txinEval.isSignedForPubKey(
         asset_single->getPubKey()->getCompressedKey()));
   }

   //create feed from asset wallet 2
   Signer signer3;
   auto feed_ms3 = std::make_shared<ResolverFeed_AssetWalletSingle_ForMultisig>(
      assetWlt_2);
   auto assetFeed3 = std::make_shared<ResolverUtils::CustomFeed>(
      addr_p2wsh, feed_ms3);
   signer3.deserializeState(signer2.serializeState());

   {
      //make sure sig was properly carried over with state
      EXPECT_FALSE(signer3.isSigned());
      signerState = signer3.evaluateSignedState();

      EXPECT_EQ(signerState.getEvalMapSize(), 2U);
      auto&& txinEval = signerState.getSignedStateForInput(0);
      EXPECT_EQ(txinEval.getSigCount(), 1U);

      auto asset_single = std::dynamic_pointer_cast<Assets::AssetEntry_Single>(asset1);
      ASSERT_NE(asset_single, nullptr);
      ASSERT_TRUE(txinEval.isSignedForPubKey(
         asset_single->getPubKey()->getCompressedKey()));
   }

   signer3.setFeed(assetFeed3);
   {
      auto lock = assetWlt_2->lockDecryptedContainer({});
      signer3.sign();

      signerState = signer3.evaluateSignedState();
      EXPECT_EQ(signerState.getEvalMapSize(), 2U);
      auto&& txinEval = signerState.getSignedStateForInput(0);
      EXPECT_EQ(txinEval.getSigCount(), 2U);

      auto asset_single = std::dynamic_pointer_cast<Assets::AssetEntry_Single>(asset2);
      ASSERT_NE(asset_single, nullptr);
      ASSERT_TRUE(txinEval.isSignedForPubKey(asset_single->getPubKey()->getCompressedKey()));
   }

   {
      auto assetFeed4 = std::make_shared<ResolverFeed_AssetWalletSingle>(assetWlt_2);
      signer3.resetFeed();
      signer3.setFeed(assetFeed4);
      auto lock = assetWlt_2->lockDecryptedContainer({});
      signer3.sign();
   }

   ASSERT_TRUE(signer3.isSigned());
   EXPECT_TRUE(signer3.verify());

   {
      //should have 2 sigs now
      EXPECT_TRUE(signer3.isSigned());
      signerState = signer3.evaluateSignedState();

      EXPECT_EQ(signerState.getEvalMapSize(), 2U);
      auto&& txinEval = signerState.getSignedStateForInput(0);
      EXPECT_EQ(txinEval.getSigCount(), 2U);

      auto asset_single = std::dynamic_pointer_cast<Assets::AssetEntry_Single>(asset1);
      ASSERT_NE(asset_single, nullptr);
      ASSERT_TRUE(txinEval.isSignedForPubKey(
         asset_single->getPubKey()->getCompressedKey()));

      asset_single = std::dynamic_pointer_cast<Assets::AssetEntry_Single>(asset2);
      ASSERT_NE(asset_single, nullptr);
      ASSERT_TRUE(txinEval.isSignedForPubKey(asset_single->getPubKey()->getCompressedKey()));
   }

   auto tx1 = signer3.serializeSignedTx();
   auto zcHash = signer3.getTxId();

   //broadcast the last one
   DBTestUtils::ZcVector zcVec;
   zcVec.push_back(tx1, 15000000);

   DBTestUtils::pushNewZc(theBDMt_, zcVec);
   DBTestUtils::waitOnNewZcSignal(clients_, bdvID);

   //grab ZC from DB and verify it again
   auto zc_from_db = DBTestUtils::getTxByHash(clients_, bdvID, zcHash);
   auto raw_tx = zc_from_db.serialize();
   auto bctx = BCTX::parse(raw_tx);
   TransactionVerifier tx_verifier(*bctx, unspentVec);

   ASSERT_TRUE(tx_verifier.evaluateState().isValid());

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 48 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 55 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 8  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 0  * COIN);

   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[0], bdm), 9 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(asset4_singlesig->getPrefixedHash(), bdm), 0 * COIN);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(SignerTest, SpendTest_MultipleSigners_DifferentInputs)
{
   TestUtils::setBlocks({ "0", "1", "2", "3" }, blk0dat_);

   initBDM();
   clients_->init();
   theBDMt_->start(Config::DBSettings::initMode());
   ASSERT_EQ(theBDMt_->bdm()->waitUntilReady(5s), BDMState::Ready);
   auto bdm = theBDMt_->bdm();
   auto bdvID = DBTestUtils::registerBDV(
      clients_, Config::BitcoinSettings::getMagicBytes());

   std::vector<BinaryData> scrAddrVec {
      TestChain::scrAddrA,
      TestChain::scrAddrB,
      TestChain::scrAddrC,
      TestChain::scrAddrD,
      TestChain::scrAddrE
   };
   Wallets::IO::CreateWalletParams params{
      homedir_,
      Passphrase::SetNew{1ms, 0, {}},
      Passphrase::SetNew{1ms, 0, {}},
      nullptr, 3
   };

   //// create 2 assetWlt ////
   std::unique_ptr<Seeds::ClearTextSeed> seed1(
      new Seeds::ClearTextSeed_Armory());
   auto assetWlt_1 = Wallets::AssetWallet_Single::createFromSeed(
      std::move(seed1), params);

   std::unique_ptr<Seeds::ClearTextSeed> seed2(
      new Seeds::ClearTextSeed_Armory());
   auto assetWlt_2 = Wallets::AssetWallet_Single::createFromSeed(
      std::move(seed2), params);

   //register with db
   std::vector<std::shared_ptr<AddressEntry>> addrVec_1;
   addrVec_1.push_back(assetWlt_1->getNewAddress());
   addrVec_1.push_back(assetWlt_1->getNewAddress());
   addrVec_1.push_back(assetWlt_1->getNewAddress());

   std::vector<BinaryData> hashVec_1;
   for (auto addrPtr : addrVec_1) {
      hashVec_1.push_back(addrPtr->getPrefixedHash());
   }

   std::vector<std::shared_ptr<AddressEntry>> addrVec_2;
   addrVec_2.push_back(assetWlt_2->getNewAddress());
   addrVec_2.push_back(assetWlt_2->getNewAddress());
   addrVec_2.push_back(assetWlt_2->getNewAddress());

   std::vector<BinaryData> hashVec_2;
   for (auto addrPtr : addrVec_2) {
      hashVec_2.push_back(addrPtr->getPrefixedHash());
   }

   DBTestUtils::registerWallet(clients_, bdvID, scrAddrVec, "wallet1",
      false);
   DBTestUtils::registerWallet(clients_, bdvID, hashVec_1, assetWlt_1->getID(),
      false);
   DBTestUtils::registerWallet(clients_, bdvID, hashVec_2, assetWlt_2->getID(),
      false);
   auto bdvPtr = DBTestUtils::getBDV(clients_, bdvID);

   //wait on signals
   DBTestUtils::goOnline(clients_, bdvID);
   DBTestUtils::waitOnBDVReady(clients_, bdvID);

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 30 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 55 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 5  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 30 * COIN);

   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec_1[0], bdm), 0 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec_2[0], bdm), 0 * COIN);

   {
      ////spend 12 to wlt_1, 15 to wlt_2 from wlt
      ////send rest back to scrAddrA

      auto spendVal = 27 * COIN;
      Signer signer;

      //instantiate resolver feed overloaded object
      auto feed = std::make_shared<ResolverUtils::TestResolverFeed>();
      feed->addPrivKey(TestChain::privKeyAddrB.getRef());
      feed->addPrivKey(TestChain::privKeyAddrC.getRef());
      feed->addPrivKey(TestChain::privKeyAddrD.getRef());
      feed->addPrivKey(TestChain::privKeyAddrE.getRef());

      //get utxo list for spend value
      auto unspentVec = DBTestUtils::getUTXOsForScrAddrs(bdm, {
         TestChain::scrAddrB,
         TestChain::scrAddrC,
         TestChain::scrAddrD,
         TestChain::scrAddrE
      });

      std::vector<UTXO> utxoVec;
      uint64_t tval = 0;
      auto utxoIter = unspentVec.begin();
      while (utxoIter != unspentVec.end()) {
         tval += utxoIter->getAmount();
         utxoVec.push_back(*utxoIter);

         if (tval > spendVal) {
            break;
         }
         ++utxoIter;
      }

      //create script spender objects
      uint64_t total = 0;
      for (auto& utxo : utxoVec) {
         total += utxo.getAmount();
         signer.addSpender(getSpenderPtr(utxo));
      }

      //spend 12 to p2pkh script hash
      signer.addRecipient(addrVec_1[0]->getRecipient(12 * COIN));

      //spend 15 to p2pkh script hash
      signer.addRecipient(addrVec_2[0]->getRecipient(15 * COIN));

      if (total > spendVal) {
         //change to scrAddrD, no fee
         auto changeVal = total - spendVal;
         auto recipientChange = std::make_shared<Recipient_P2PKH>(
            TestChain::scrAddrD.getSliceCopy(1, 20), changeVal);
         signer.addRecipient(recipientChange);
      }

      //sign, verify then broadcast
      signer.setFeed(feed);
      signer.sign();
      EXPECT_TRUE(signer.verify());

      DBTestUtils::ZcVector zcVec;
      zcVec.push_back(signer.serializeSignedTx(), 14000000);

      DBTestUtils::pushNewZc(theBDMt_, zcVec);
      DBTestUtils::waitOnNewZcSignal(clients_, bdvID);
   }

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 30 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 55 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 8  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 0  * COIN);

   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec_1[0], bdm), 12 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec_2[0], bdm), 15 * COIN);

   //spend 18 back to wlt, split change among the 2

   //get utxo list for spend value
   auto unspentVec_1 = DBTestUtils::getZCUTXOs(bdm, {hashVec_1[0]});
   auto unspentVec_2 = DBTestUtils::getZCUTXOs(bdm, {hashVec_2[0]});

   BinaryData serializedSignerState;
   std::string stringState;
   auto assetFeed2 = std::make_shared<ResolverFeed_AssetWalletSingle>(assetWlt_1);
   auto assetFeed3 = std::make_shared<ResolverFeed_AssetWalletSingle>(assetWlt_2);

   {
      auto spendVal = 8 * COIN;
      Signer signer2;
      signer2.setFlags(SCRIPT_VERIFY_SEGWIT);

      //create feed from asset wallet 1

      //create wlt_1 spenders
      uint64_t total = 0;
      for (const auto& utxo : unspentVec_1) {
         total += utxo.getAmount();
         signer2.addSpender(getSpenderPtr(utxo));
      }

      //spend 18 to addrB, use P2PKH
      auto recipient2 = std::make_shared<Recipient_P2PKH>(
         TestChain::scrAddrB.getSliceCopy(1, 20), 18 * COIN);
      signer2.addRecipient(recipient2);

      //change back to wlt_1
      if (total > spendVal) {
         //spend 4 to p2pkh script hash
         signer2.addRecipient(addrVec_1[1]->getRecipient(total - spendVal));
      }

      serializedSignerState = std::move(signer2.serializeState());
      stringState = signer2.toString(
         SignerStringFormat::TxSigCollect_Modern);
   }

   {
      //serialize signer 2, deser with signer3 and populate
      auto spendVal = 10 * COIN;
      Signer signer3;
      signer3.deserializeState(serializedSignerState);

      //add spender from wlt_2
      uint64_t total = 0;
      for (const auto& utxo : unspentVec_2) {
         total += utxo.getAmount();
         signer3.addSpender(getSpenderPtr(utxo));
      }

      //set change
      if (total > spendVal) {
         //spend 4 to p2pkh script hash
         signer3.addRecipient(addrVec_2[1]->getRecipient(total - spendVal));
      }
      serializedSignerState = std::move(signer3.serializeState());
   }

   //sign, verify & return signed tx
   Signer signer4;
   signer4.deserializeState(serializedSignerState);
   signer4.setFeed(assetFeed2);

   {
      auto lock = assetWlt_1->lockDecryptedContainer({});
      signer4.sign();
   }

   EXPECT_FALSE(signer4.verify());
   EXPECT_FALSE(signer4.isResolved());
   EXPECT_FALSE(signer4.isSigned());

   Signer signer5;
   signer5.deserializeState(signer4.serializeState());
   signer5.setFeed(assetFeed3);

   {
      auto lock = assetWlt_2->lockDecryptedContainer({});
      signer5.sign();
   }

   ASSERT_TRUE(signer5.isSigned());
   EXPECT_TRUE(signer5.verify());
   auto tx1 = signer5.serializeSignedTx();

   //broadcast the last one
   DBTestUtils::ZcVector zcVec;
   zcVec.push_back(tx1, 15000000);

   DBTestUtils::pushNewZc(theBDMt_, zcVec);
   DBTestUtils::waitOnNewZcSignal(clients_, bdvID);

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 48 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 55 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 8  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 0  * COIN);

   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec_1[0], bdm), 0 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec_1[1], bdm), 4 * COIN);

   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec_2[0], bdm), 0 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec_2[1], bdm), 5 * COIN);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(SignerTest, SpendTest_MultipleSigners_DifferentInputs_Strings)
{
   TestUtils::setBlocks({ "0", "1", "2", "3" }, blk0dat_);

   initBDM();
   clients_->init();
   theBDMt_->start(Config::DBSettings::initMode());
   ASSERT_EQ(theBDMt_->bdm()->waitUntilReady(5s), BDMState::Ready);
   auto bdm = theBDMt_->bdm();
   auto bdvID = DBTestUtils::registerBDV(
      clients_, Config::BitcoinSettings::getMagicBytes());

   std::vector<BinaryData> scrAddrVec {
      TestChain::scrAddrA,
      TestChain::scrAddrB,
      TestChain::scrAddrC,
      TestChain::scrAddrD,
      TestChain::scrAddrE
   };
   Wallets::IO::CreateWalletParams params{
      homedir_,
      Passphrase::SetNew{1ms, 0, {}},
      Passphrase::SetNew{1ms, 0, {}},
      nullptr, 3
   };

   //// create 2 assetWlt ////
   std::unique_ptr<Seeds::ClearTextSeed> seed1(
      new Seeds::ClearTextSeed_Armory());
   auto assetWlt_1 = Wallets::AssetWallet_Single::createFromSeed(
      std::move(seed1), params);

   std::unique_ptr<Seeds::ClearTextSeed> seed2(
      new Seeds::ClearTextSeed_Armory());
   auto assetWlt_2 = Wallets::AssetWallet_Single::createFromSeed(
      std::move(seed2), params);

   //register with db
   std::vector<std::shared_ptr<AddressEntry>> addrVec_1;
   addrVec_1.push_back(assetWlt_1->getNewAddress());
   addrVec_1.push_back(assetWlt_1->getNewAddress());
   addrVec_1.push_back(assetWlt_1->getNewAddress());

   std::vector<BinaryData> hashVec_1;
   for (auto addrPtr : addrVec_1) {
      hashVec_1.push_back(addrPtr->getPrefixedHash());
   }

   std::vector<std::shared_ptr<AddressEntry>> addrVec_2;
   addrVec_2.push_back(assetWlt_2->getNewAddress());
   addrVec_2.push_back(assetWlt_2->getNewAddress());
   addrVec_2.push_back(assetWlt_2->getNewAddress());

   std::vector<BinaryData> hashVec_2;
   for (auto addrPtr : addrVec_2) {
      hashVec_2.push_back(addrPtr->getPrefixedHash());
   }

   DBTestUtils::registerWallet(clients_, bdvID, scrAddrVec, "wallet1",
      false);
   DBTestUtils::registerWallet(clients_, bdvID, hashVec_1, assetWlt_1->getID(),
      false);
   DBTestUtils::registerWallet(clients_, bdvID, hashVec_2, assetWlt_2->getID(),
      false);
   auto bdvPtr = DBTestUtils::getBDV(clients_, bdvID);

   //wait on signals
   DBTestUtils::goOnline(clients_, bdvID);
   DBTestUtils::waitOnBDVReady(clients_, bdvID);

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 30 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 55 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 5  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 30 * COIN);

   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec_1[0], bdm), 0 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec_2[0], bdm), 0 * COIN);

   {
      ////spend 12 to wlt_1, 15 to wlt_2 from wlt
      ////send rest back to scrAddrA

      auto spendVal = 27 * COIN;
      Signer signer;

      //instantiate resolver feed overloaded object
      auto feed = std::make_shared<ResolverUtils::TestResolverFeed>();
      feed->addPrivKey(TestChain::privKeyAddrB.getRef());
      feed->addPrivKey(TestChain::privKeyAddrC.getRef());
      feed->addPrivKey(TestChain::privKeyAddrD.getRef());
      feed->addPrivKey(TestChain::privKeyAddrE.getRef());

      //get utxo list for spend value
      auto unspentVec = DBTestUtils::getUTXOsForScrAddrs(bdm, {
         TestChain::scrAddrB,
         TestChain::scrAddrC,
         TestChain::scrAddrD,
         TestChain::scrAddrE
      });

      std::vector<UTXO> utxoVec;
      uint64_t tval = 0;
      auto utxoIter = unspentVec.begin();
      while (utxoIter != unspentVec.end()) {
         tval += utxoIter->getAmount();
         utxoVec.push_back(*utxoIter);

         if (tval > spendVal) {
            break;
         }
         ++utxoIter;
      }

      //create script spender objects
      uint64_t total = 0;
      for (auto& utxo : utxoVec) {
         total += utxo.getAmount();
         signer.addSpender(getSpenderPtr(utxo));
      }

      //spend 12 to p2pkh script hash
      signer.addRecipient(addrVec_1[0]->getRecipient(12 * COIN));

      //spend 15 to p2pkh script hash
      signer.addRecipient(addrVec_2[0]->getRecipient(15 * COIN));

      if (total > spendVal) {
         //change to scrAddrD, no fee
         auto changeVal = total - spendVal;
         auto recipientChange = std::make_shared<Recipient_P2PKH>(
            TestChain::scrAddrD.getSliceCopy(1, 20), changeVal);
         signer.addRecipient(recipientChange);
      }

      //sign, verify then broadcast
      signer.setFeed(feed);
      signer.sign();
      EXPECT_TRUE(signer.verify());

      DBTestUtils::ZcVector zcVec;
      zcVec.push_back(signer.serializeSignedTx(), 14000000);

      DBTestUtils::pushNewZc(theBDMt_, zcVec);
      DBTestUtils::waitOnNewZcSignal(clients_, bdvID);
   }

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 30 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 55 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 8  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 0  * COIN);

   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec_1[0], bdm), 12 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec_2[0], bdm), 15 * COIN);

   //spend 18 back to wlt, split change among the 2

   //get utxo list for spend value
   auto unspentVec_1 = DBTestUtils::getZCUTXOs(bdm, {hashVec_1[0]});
   auto unspentVec_2 = DBTestUtils::getZCUTXOs(bdm, {hashVec_2[0]});

   std::string stringState;
   auto assetFeed2 = std::make_shared<ResolverFeed_AssetWalletSingle>(assetWlt_1);
   auto assetFeed3 = std::make_shared<ResolverFeed_AssetWalletSingle>(assetWlt_2);

   {
      auto spendVal = 8 * COIN;
      Signer signer2;
      signer2.setFlags(SCRIPT_VERIFY_SEGWIT);

      //create feed from asset wallet 1

      //create wlt_1 spenders
      uint64_t total = 0;
      for (const auto& utxo : unspentVec_1) {
         total += utxo.getAmount();
         signer2.addSpender(getSpenderPtr(utxo));
      }

      //spend 18 to addrB, use P2PKH
      auto recipient2 = std::make_shared<Recipient_P2PKH>(
         TestChain::scrAddrB.getSliceCopy(1, 20), 18 * COIN);
      signer2.addRecipient(recipient2);

      //change back to wlt_1
      if (total > spendVal) {
         //spend 4 to p2pkh script hash
         signer2.addRecipient(addrVec_1[1]->getRecipient(total - spendVal));
      }

      stringState = signer2.toString(
         SignerStringFormat::TxSigCollect_Modern);
   }

   {
      //serialize signer 2, deser with signer3 and populate
      auto spendVal = 10 * COIN;
      auto signer3 = Signer::fromString(stringState);

      //add spender from wlt_2
      uint64_t total = 0;
      for (const auto& utxo : unspentVec_2) {
         total += utxo.getAmount();
         signer3.addSpender(getSpenderPtr(utxo));
      }

      //set change
      if (total > spendVal) {
         //spend 4 to p2pkh script hash
         signer3.addRecipient(addrVec_2[1]->getRecipient(total - spendVal));
      }

      stringState = std::move(signer3.toString(
         SignerStringFormat::TxSigCollect_Modern));
   }


   //sign, verify & return signed tx
   auto signer4 = Signer::fromString(stringState);
   signer4.setFeed(assetFeed2);

   {
      auto lock = assetWlt_1->lockDecryptedContainer({});
      signer4.sign();
   }

   EXPECT_FALSE(signer4.verify());
   EXPECT_FALSE(signer4.isResolved());
   EXPECT_FALSE(signer4.isSigned());

   auto signer5 = Signer::fromString(signer4.toString(
      SignerStringFormat::TxSigCollect_Modern));
   signer5.setFeed(assetFeed3);

   {
      auto lock = assetWlt_2->lockDecryptedContainer({});
      signer5.sign();
   }

   ASSERT_TRUE(signer5.isSigned());
   EXPECT_TRUE(signer5.verify());
   auto tx1 = signer5.serializeSignedTx();

   //broadcast the last one
   DBTestUtils::ZcVector zcVec;
   zcVec.push_back(tx1, 15000000);

   DBTestUtils::pushNewZc(theBDMt_, zcVec);
   DBTestUtils::waitOnNewZcSignal(clients_, bdvID);

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 48 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 55 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 8  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 0  * COIN);

   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec_1[0], bdm), 0 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec_1[1], bdm), 4 * COIN);

   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec_2[0], bdm), 0 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec_2[1], bdm), 5 * COIN);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(SignerTest, SpendTest_MultipleSigners_DifferentInputs_StringsLegacy)
{
   TestUtils::setBlocks({ "0", "1", "2", "3" }, blk0dat_);

   initBDM();
   clients_->init();
   theBDMt_->start(Config::DBSettings::initMode());
   ASSERT_EQ(theBDMt_->bdm()->waitUntilReady(5s), BDMState::Ready);
   auto bdm = theBDMt_->bdm();
   auto bdvID = DBTestUtils::registerBDV(
      clients_, Config::BitcoinSettings::getMagicBytes());

   std::vector<BinaryData> scrAddrVec {
      TestChain::scrAddrA,
      TestChain::scrAddrB,
      TestChain::scrAddrC,
      TestChain::scrAddrD,
      TestChain::scrAddrE
   };
   Wallets::IO::CreateWalletParams params{
      homedir_,
      Passphrase::SetNew{1ms, 0, {}},
      Passphrase::SetNew{1ms, 0, {}},
      nullptr, 3
   };

   //// create 2 assetWlt ////
   std::unique_ptr<Seeds::ClearTextSeed> seed1(
      new Seeds::ClearTextSeed_Armory());
   auto assetWlt_1 = Wallets::AssetWallet_Single::createFromSeed(
      std::move(seed1), params);

   std::unique_ptr<Seeds::ClearTextSeed> seed2(
      new Seeds::ClearTextSeed_Armory());
   auto assetWlt_2 = Wallets::AssetWallet_Single::createFromSeed(
      std::move(seed2), params);

   //register with db
   std::vector<std::shared_ptr<AddressEntry>> addrVec_1;
   addrVec_1.push_back(assetWlt_1->getNewAddress());
   addrVec_1.push_back(assetWlt_1->getNewAddress());
   addrVec_1.push_back(assetWlt_1->getNewAddress());

   std::vector<BinaryData> hashVec_1;
   for (auto addrPtr : addrVec_1) {
      hashVec_1.push_back(addrPtr->getPrefixedHash());
   }

   std::vector<std::shared_ptr<AddressEntry>> addrVec_2;
   addrVec_2.push_back(assetWlt_2->getNewAddress());
   addrVec_2.push_back(assetWlt_2->getNewAddress());
   addrVec_2.push_back(assetWlt_2->getNewAddress());

   std::vector<BinaryData> hashVec_2;
   for (auto addrPtr : addrVec_2) {
      hashVec_2.push_back(addrPtr->getPrefixedHash());
   }

   DBTestUtils::registerWallet(clients_, bdvID, scrAddrVec, "wallet1",
      false);
   DBTestUtils::registerWallet(clients_, bdvID, hashVec_1, assetWlt_1->getID(),
      false);
   DBTestUtils::registerWallet(clients_, bdvID, hashVec_2, assetWlt_2->getID(),
      false);
   auto bdvPtr = DBTestUtils::getBDV(clients_, bdvID);

   //wait on signals
   DBTestUtils::goOnline(clients_, bdvID);
   DBTestUtils::waitOnBDVReady(clients_, bdvID);

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 30 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 55 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 5  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 30 * COIN);

   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec_1[0], bdm), 0 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec_2[0], bdm), 0 * COIN);

   {
      ////spend 12 to wlt_1, 15 to wlt_2 from wlt
      ////send rest back to scrAddrA

      auto spendVal = 27 * COIN;
      Signer signer;

      //instantiate resolver feed overloaded object
      auto feed = std::make_shared<ResolverUtils::TestResolverFeed>();
      feed->addPrivKey(TestChain::privKeyAddrB.getRef());
      feed->addPrivKey(TestChain::privKeyAddrC.getRef());
      feed->addPrivKey(TestChain::privKeyAddrD.getRef());
      feed->addPrivKey(TestChain::privKeyAddrE.getRef());

      //get utxo list for spend value
      auto unspentVec = DBTestUtils::getUTXOsForScrAddrs(bdm, {
         TestChain::scrAddrB,
         TestChain::scrAddrC,
         TestChain::scrAddrD,
         TestChain::scrAddrE
      });

      std::vector<UTXO> utxoVec;
      uint64_t tval = 0;
      auto utxoIter = unspentVec.begin();
      while (utxoIter != unspentVec.end()) {
         tval += utxoIter->getAmount();
         utxoVec.push_back(*utxoIter);

         if (tval > spendVal) {
            break;
         }
         ++utxoIter;
      }

      //create script spender objects
      uint64_t total = 0;
      for (auto& utxo : utxoVec) {
         total += utxo.getAmount();
         signer.addSpender(getSpenderPtr(utxo));
      }

      //spend 12 to p2pkh script hash
      signer.addRecipient(addrVec_1[0]->getRecipient(12 * COIN));

      //spend 15 to p2pkh script hash
      signer.addRecipient(addrVec_2[0]->getRecipient(15 * COIN));

      if (total > spendVal) {
         //change to scrAddrD, no fee
         auto changeVal = total - spendVal;
         auto recipientChange = std::make_shared<Recipient_P2PKH>(
            TestChain::scrAddrD.getSliceCopy(1, 20), changeVal);
         signer.addRecipient(recipientChange);
      }

      //sign, verify then broadcast
      signer.setFeed(feed);
      signer.sign();
      EXPECT_TRUE(signer.verify());

      DBTestUtils::ZcVector zcVec;
      zcVec.push_back(signer.serializeSignedTx(), 14000000);

      DBTestUtils::pushNewZc(theBDMt_, zcVec);
      DBTestUtils::waitOnNewZcSignal(clients_, bdvID);
   }

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 30 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 55 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 8  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 0  * COIN);

   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec_1[0], bdm), 12 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec_2[0], bdm), 15 * COIN);

   //spend 18 back to wlt, split change among the 2

   //get utxo list for spend value
   auto unspentVec_1 = DBTestUtils::getZCUTXOs(bdm, {hashVec_1[0]});
   auto unspentVec_2 = DBTestUtils::getZCUTXOs(bdm, {hashVec_2[0]});

   std::string stringState;
   auto assetFeed2 = std::make_shared<ResolverFeed_AssetWalletSingle>(assetWlt_1);
   auto assetFeed3 = std::make_shared<ResolverFeed_AssetWalletSingle>(assetWlt_2);

   {
      auto spendVal = 8 * COIN;
      Signer signer2;
      signer2.setFlags(SCRIPT_VERIFY_SEGWIT);

      //create feed from asset wallet 1

      //create wlt_1 spenders
      uint64_t total = 0;
      std::set<BinaryData> spenderHashes;
      for (const auto& utxo : unspentVec_1) {
         total += utxo.getAmount();
         spenderHashes.emplace(utxo.getTxHash());
         signer2.addSpender(getSpenderPtr(utxo));
      }

      //spend 18 to addrB, use P2PKH
      auto recipient2 = std::make_shared<Recipient_P2PKH>(
         TestChain::scrAddrB.getSliceCopy(1, 20), 18 * COIN);
      signer2.addRecipient(recipient2);

      //change back to wlt_1
      if (total > spendVal) {
         //spend 4 to p2pkh script hash
         signer2.addRecipient(addrVec_1[1]->getRecipient(total - spendVal));
      }

      //to serialize a signer to the legacy format, we need the supporting tx
      for (const auto& hash : spenderHashes) {
         auto supportingTx = DBTestUtils::getTxByHash(clients_, bdvID, hash);
         signer2.addSupportingTx(supportingTx.serialize());
      }
      ASSERT_TRUE(signer2.canLegacySerialize());
      stringState = signer2.toString(
         SignerStringFormat::TxSigCollect_Legacy);
   }

   {
      //serialize signer 2, deser with signer3 and populate
      auto spendVal = 10 * COIN;
      auto signer3 = Signer::fromString(stringState);

      //add spender from wlt_2
      uint64_t total = 0;
      std::set<BinaryData> spenderHashes;
      for (const auto& utxo : unspentVec_2) {
         total += utxo.getAmount();
         spenderHashes.emplace(utxo.getTxHash());
         signer3.addSpender(getSpenderPtr(utxo));
      }

      //set change
      if (total > spendVal) {
         //spend 4 to p2pkh script hash
         signer3.addRecipient(addrVec_2[1]->getRecipient(total - spendVal));
      }

      //to serialize a signer to the legacy format, we need the supporting tx
      for (const auto& hash : spenderHashes) {
         auto supportingTx = DBTestUtils::getTxByHash(clients_, bdvID, hash);
         signer3.addSupportingTx(supportingTx.serialize());
      }

      ASSERT_TRUE(signer3.canLegacySerialize());
      stringState = move(signer3.toString(
         SignerStringFormat::TxSigCollect_Legacy));
   }


   //sign, verify & return signed tx
   auto signer4 = Signer::fromString(stringState);
   signer4.setFeed(assetFeed2);

   {
      auto lock = assetWlt_1->lockDecryptedContainer({});
      signer4.sign();
   }

   EXPECT_FALSE(signer4.verify());
   EXPECT_FALSE(signer4.isResolved());
   EXPECT_FALSE(signer4.isSigned());

   auto signer5 = Signer::fromString(signer4.toString(
      SignerStringFormat::TxSigCollect_Legacy));
   signer5.setFeed(assetFeed3);

   {
      auto lock = assetWlt_2->lockDecryptedContainer({});
      signer5.sign();
   }

   ASSERT_TRUE(signer5.isSigned());
   EXPECT_TRUE(signer5.verify());
   auto tx1 = signer5.serializeSignedTx();

   //broadcast the last one
   DBTestUtils::ZcVector zcVec;
   zcVec.push_back(tx1, 15000000);

   DBTestUtils::pushNewZc(theBDMt_, zcVec);
   DBTestUtils::waitOnNewZcSignal(clients_, bdvID);

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 48 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 55 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 8  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 0  * COIN);

   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec_1[0], bdm), 0 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec_1[1], bdm), 4 * COIN);

   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec_2[0], bdm), 0 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec_2[1], bdm), 5 * COIN);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(SignerTest, SpendTest_MultipleSigners_ParallelSigning)
{
   TestUtils::setBlocks({ "0", "1", "2", "3" }, blk0dat_);

   initBDM();
   clients_->init();
   theBDMt_->start(Config::DBSettings::initMode());
   ASSERT_EQ(theBDMt_->bdm()->waitUntilReady(5s), BDMState::Ready);
   auto bdm = theBDMt_->bdm();
   auto bdvID = DBTestUtils::registerBDV(
      clients_, Config::BitcoinSettings::getMagicBytes());

   std::vector<BinaryData> scrAddrVec {
      TestChain::scrAddrA,
      TestChain::scrAddrB,
      TestChain::scrAddrC,
      TestChain::scrAddrD,
      TestChain::scrAddrE
   };
   Wallets::IO::CreateWalletParams params{
      homedir_,
      Passphrase::SetNew{1ms, 0, {}},
      Passphrase::SetNew{1ms, 0, {}},
      nullptr, 3
   };

   //// create 2 assetWlt ////
   std::unique_ptr<Seeds::ClearTextSeed> seed1(
      new Seeds::ClearTextSeed_Armory());
   auto assetWlt_1 = Wallets::AssetWallet_Single::createFromSeed(
      std::move(seed1), params);

   std::unique_ptr<Seeds::ClearTextSeed> seed2(
      new Seeds::ClearTextSeed_Armory());
   auto assetWlt_2 = Wallets::AssetWallet_Single::createFromSeed(
      std::move(seed2), params);

   //register with db
   std::vector<std::shared_ptr<AddressEntry>> addrVec_1;
   addrVec_1.push_back(assetWlt_1->getNewAddress());
   addrVec_1.push_back(assetWlt_1->getNewAddress());
   addrVec_1.push_back(assetWlt_1->getNewAddress());

   std::vector<BinaryData> hashVec_1;
   for (auto addrPtr : addrVec_1) {
      hashVec_1.push_back(addrPtr->getPrefixedHash());
   }

   std::vector<std::shared_ptr<AddressEntry>> addrVec_2;
   addrVec_2.push_back(assetWlt_2->getNewAddress());
   addrVec_2.push_back(assetWlt_2->getNewAddress());
   addrVec_2.push_back(assetWlt_2->getNewAddress());

   std::vector<BinaryData> hashVec_2;
   for (auto addrPtr : addrVec_2) {
      hashVec_2.push_back(addrPtr->getPrefixedHash());
   }

   DBTestUtils::registerWallet(clients_, bdvID, scrAddrVec, "wallet1",
      false);
   DBTestUtils::registerWallet(clients_, bdvID, hashVec_1, assetWlt_1->getID(),
      false);
   DBTestUtils::registerWallet(clients_, bdvID, hashVec_2, assetWlt_2->getID(),
      false);
   auto bdvPtr = DBTestUtils::getBDV(clients_, bdvID);

   //wait on signals
   DBTestUtils::goOnline(clients_, bdvID);
   DBTestUtils::waitOnBDVReady(clients_, bdvID);

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 30 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 55 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 5  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 30 * COIN);

   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec_1[0], bdm), 0 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec_2[0], bdm), 0 * COIN);

   {
      ////spend 12 to wlt_1, 15 to wlt_2 from wlt
      ////send rest back to scrAddrA

      auto spendVal = 27 * COIN;
      Signer signer;

      //instantiate resolver feed overloaded object
      auto feed = std::make_shared<ResolverUtils::TestResolverFeed>();
      feed->addPrivKey(TestChain::privKeyAddrB.getRef());
      feed->addPrivKey(TestChain::privKeyAddrC.getRef());
      feed->addPrivKey(TestChain::privKeyAddrD.getRef());
      feed->addPrivKey(TestChain::privKeyAddrE.getRef());

      //get utxo list for spend value
      auto unspentVec = DBTestUtils::getUTXOsForScrAddrs(bdm, {
         TestChain::scrAddrB,
         TestChain::scrAddrC,
         TestChain::scrAddrD,
         TestChain::scrAddrE
      });

      std::vector<UTXO> utxoVec;
      uint64_t tval = 0;
      auto utxoIter = unspentVec.begin();
      while (utxoIter != unspentVec.end()) {
         tval += utxoIter->getAmount();
         utxoVec.push_back(*utxoIter);

         if (tval > spendVal) {
            break;
         }
         ++utxoIter;
      }

      //create script spender objects
      uint64_t total = 0;
      for (auto& utxo : utxoVec) {
         total += utxo.getAmount();
         signer.addSpender(getSpenderPtr(utxo));
      }

      //spend 12 to p2pkh script hash
      signer.addRecipient(addrVec_1[0]->getRecipient(12 * COIN));

      //spend 15 to p2pkh script hash
      signer.addRecipient(addrVec_2[0]->getRecipient(15 * COIN));

      if (total > spendVal) {
         //change to scrAddrD, no fee
         auto changeVal = total - spendVal;
         auto recipientChange = std::make_shared<Recipient_P2PKH>(
            TestChain::scrAddrD.getSliceCopy(1, 20), changeVal);
         signer.addRecipient(recipientChange);
      }

      //sign, verify then broadcast
      signer.setFeed(feed);
      signer.sign();
      EXPECT_TRUE(signer.verify());

      DBTestUtils::ZcVector zcVec;
      zcVec.push_back(signer.serializeSignedTx(), 14000000);

      DBTestUtils::pushNewZc(theBDMt_, zcVec);
      DBTestUtils::waitOnNewZcSignal(clients_, bdvID);
   }

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 30 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 55 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 8  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 0  * COIN);

   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec_1[0], bdm), 12 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec_2[0], bdm), 15 * COIN);

   //spend 18 back to wlt, split change among the 2

   //get utxo list for spend value
   auto unspentVec_1 = DBTestUtils::getZCUTXOs(bdm, {hashVec_1[0]});
   auto unspentVec_2 = DBTestUtils::getZCUTXOs(bdm, {hashVec_2[0]});
   BinaryData serializedSignerState;

   {
      //create first signer, set outpoint from wlt_1 and change to wlt_1
      auto spendVal = 8 * COIN;
      Signer signer2;
      signer2.setFlags(SCRIPT_VERIFY_SEGWIT);

      //create feed from asset wallet 1

      //create wlt_1 spenders
      uint64_t total = 0;
      for (auto& utxo : unspentVec_1) {
         total += utxo.getAmount();
         signer2.addSpender(getSpenderPtr(utxo));
      }

      //spend 18 to addrB, use P2PKH
      auto recipient2 = std::make_shared<Recipient_P2PKH>(
         TestChain::scrAddrB.getSliceCopy(1, 20), 18 * COIN);
      signer2.addRecipient(recipient2);

      //change back to wlt_1
      if (total > spendVal) {
         //spend 4 to p2pkh script hash
         signer2.addRecipient(addrVec_1[1]->getRecipient(total - spendVal));
      }
      serializedSignerState = std::move(signer2.serializeState());
   }

   {
      //serialize signer 2, deser with signer3 and populate with outpoint and 
      //change from wlt_2
      auto spendVal = 10 * COIN;
      Signer signer3;
      signer3.deserializeState(serializedSignerState);

      //add spender from wlt_2
      uint64_t total = 0;
      for (auto& utxo : unspentVec_2) {
         total += utxo.getAmount();
         signer3.addSpender(getSpenderPtr(utxo));
      }

      //set change
      if (total > spendVal) {
         //spend 4 to p2pkh script hash
         signer3.addRecipient(addrVec_2[1]->getRecipient(total - spendVal));
      }
      serializedSignerState = std::move(signer3.serializeState());
   }

   auto assetFeed2 = std::make_shared<ResolverFeed_AssetWalletSingle>(assetWlt_1);
   auto assetFeed3 = std::make_shared<ResolverFeed_AssetWalletSingle>(assetWlt_2);

   //deser to new signer, this time populate with feed and utxo from wlt_1
   Signer signer4;
   signer4.setFeed(assetFeed2);
   for (auto& utxo : unspentVec_1) {
      signer4.addSpender(getSpenderPtr(utxo));
   }

   signer4.deserializeState(serializedSignerState);
   {
      auto lock = assetWlt_1->lockDecryptedContainer({});
      signer4.sign();
   }

   EXPECT_FALSE(signer4.verify());
   EXPECT_FALSE(signer4.isResolved());
   EXPECT_FALSE(signer4.isSigned());

   //deser from same state into wlt_2 signer
   Signer signer5;

   //in this case, we can't set the utxos first then deser the state, as it would break
   //utxo ordering. we have to deser first, then populate utxos
   signer5.deserializeState(serializedSignerState);

   for (auto& utxo : unspentVec_2) {
      UTXO entry(utxo.amount, utxo.txHeight, utxo.txIndex, utxo.txOutIndex,
         std::move(utxo.txHash), std::move(utxo.script));
      signer5.populateUtxo(entry);
   }

   //finally set the feed
   signer5.setFeed(assetFeed3);

   {
      auto lock = assetWlt_2->lockDecryptedContainer({});
      signer5.sign();
   }

   EXPECT_FALSE(signer5.verify());

   //now serialize both signers into the final signer, verify and broadcast
   Signer signer6;
   signer6.deserializeState(signer4.serializeState());
   signer6.deserializeState(signer5.serializeState());

   ASSERT_TRUE(signer6.isSigned());
   EXPECT_TRUE(signer6.verify());

   //try again in the opposite order, that should not matter
   Signer signer7;
   signer7.deserializeState(signer5.serializeState());
   signer7.deserializeState(signer4.serializeState());

   ASSERT_TRUE(signer7.isSigned());
   EXPECT_TRUE(signer7.verify());

   auto tx1 = signer7.serializeSignedTx();

   //broadcast the last one
   DBTestUtils::ZcVector zcVec;
   zcVec.push_back(tx1, 15000000);

   DBTestUtils::pushNewZc(theBDMt_, zcVec);
   DBTestUtils::waitOnNewZcSignal(clients_, bdvID);

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 48 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 55 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 8  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 0  * COIN);

   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec_1[0], bdm), 0 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec_1[1], bdm), 4 * COIN);

   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec_2[0], bdm), 0 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec_2[1], bdm), 5 * COIN);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(SignerTest, SpendTest_MultipleSigners_ParallelSigning_GetUnsignedTx)
{
   TestUtils::setBlocks({ "0", "1", "2", "3" }, blk0dat_);

   initBDM();
   clients_->init();
   theBDMt_->start(Config::DBSettings::initMode());
   ASSERT_EQ(theBDMt_->bdm()->waitUntilReady(5s), BDMState::Ready);
   auto bdm = theBDMt_->bdm();
   auto bdvID = DBTestUtils::registerBDV(
      clients_, Config::BitcoinSettings::getMagicBytes());

   std::vector<BinaryData> scrAddrVec {
      TestChain::scrAddrA,
      TestChain::scrAddrB,
      TestChain::scrAddrC,
      TestChain::scrAddrD,
      TestChain::scrAddrE
   };

   Wallets::IO::CreateWalletParams params{
      homedir_,
      Passphrase::SetNew{1ms, 0, {}},
      Passphrase::SetNew{1ms, 0, {}},
      nullptr, 3
   };

   //// create 2 assetWlt ////
   std::unique_ptr<Seeds::ClearTextSeed> seed1(
      new Seeds::ClearTextSeed_BIP32(
         Seeds::SeedType::BIP32_Structured));
   auto assetWlt_1 = Wallets::AssetWallet_Single::createFromSeed(
      std::move(seed1), params);

   std::unique_ptr<Seeds::ClearTextSeed> seed2(
      new Seeds::ClearTextSeed_BIP32(
         Seeds::SeedType::BIP32_Structured));
   auto assetWlt_2 = Wallets::AssetWallet_Single::createFromSeed(
      std::move(seed2), params);

   //register with db
   std::vector<std::shared_ptr<AddressEntry>> addrVec_1;
   addrVec_1.push_back(assetWlt_1->getNewAddress(AddressEntryType::P2WPKH));
   addrVec_1.push_back(assetWlt_1->getNewAddress(AddressEntryType::P2WPKH));
   addrVec_1.push_back(assetWlt_1->getNewAddress(AddressEntryType::P2WPKH));

   std::vector<BinaryData> hashVec_1;
   for (auto addrPtr : addrVec_1) {
      hashVec_1.push_back(addrPtr->getPrefixedHash());
   }

   std::vector<std::shared_ptr<AddressEntry>> addrVec_2;
   addrVec_2.push_back(assetWlt_2->getNewAddress(AddressEntryType::P2WPKH));
   addrVec_2.push_back(assetWlt_2->getNewAddress(AddressEntryType::P2WPKH));
   addrVec_2.push_back(assetWlt_2->getNewAddress(AddressEntryType::P2WPKH));

   std::vector<BinaryData> hashVec_2;
   for (auto addrPtr : addrVec_2) {
      hashVec_2.push_back(addrPtr->getPrefixedHash());
   }

   DBTestUtils::registerWallet(clients_, bdvID, scrAddrVec, "wallet1",
      false);
   DBTestUtils::registerWallet(clients_, bdvID, hashVec_1, assetWlt_1->getID(),
      false);
   DBTestUtils::registerWallet(clients_, bdvID, hashVec_2, assetWlt_2->getID(),
      false);
   auto bdvPtr = DBTestUtils::getBDV(clients_, bdvID);

   //wait on signals
   DBTestUtils::goOnline(clients_, bdvID);
   DBTestUtils::waitOnBDVReady(clients_, bdvID);

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 30 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 55 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 5  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 30 * COIN);

   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec_1[0], bdm), 0 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec_2[0], bdm), 0 * COIN);

   {
      ////spend 12 to wlt_1, 15 to wlt_2 from wlt
      ////send rest back to scrAddrA

      auto spendVal = 27 * COIN;
      Signer signer;

      //instantiate resolver feed overloaded object
      auto feed = std::make_shared<ResolverUtils::TestResolverFeed>();
      feed->addPrivKey(TestChain::privKeyAddrB.getRef());
      feed->addPrivKey(TestChain::privKeyAddrC.getRef());
      feed->addPrivKey(TestChain::privKeyAddrD.getRef());
      feed->addPrivKey(TestChain::privKeyAddrE.getRef());

      //get utxo list for spend value
      auto unspentVec = DBTestUtils::getUTXOsForScrAddrs(bdm, {
         TestChain::scrAddrB,
         TestChain::scrAddrC,
         TestChain::scrAddrD,
         TestChain::scrAddrE
      });

      std::vector<UTXO> utxoVec;
      uint64_t tval = 0;
      auto utxoIter = unspentVec.begin();
      while (utxoIter != unspentVec.end()) {
         tval += utxoIter->getAmount();
         utxoVec.push_back(*utxoIter);

         if (tval > spendVal) {
            break;
         }
         ++utxoIter;
      }

      //create script spender objects
      uint64_t total = 0;
      for (auto& utxo : utxoVec) {
         total += utxo.getAmount();
         signer.addSpender(getSpenderPtr(utxo));
      }

      //spend 12 to p2pkh script hash
      signer.addRecipient(addrVec_1[0]->getRecipient(12 * COIN));

      //spend 15 to p2pkh script hash
      signer.addRecipient(addrVec_2[0]->getRecipient(15 * COIN));

      if (total > spendVal) {
         //change to scrAddrD, no fee
         auto changeVal = total - spendVal;
         auto recipientChange = std::make_shared<Recipient_P2PKH>(
            TestChain::scrAddrD.getSliceCopy(1, 20), changeVal);
         signer.addRecipient(recipientChange);
      }

      //sign, verify then broadcast
      signer.setFeed(feed);
      signer.sign();
      EXPECT_TRUE(signer.verify());

      DBTestUtils::ZcVector zcVec;
      zcVec.push_back(signer.serializeSignedTx(), 14000000);

      DBTestUtils::pushNewZc(theBDMt_, zcVec);
      DBTestUtils::waitOnNewZcSignal(clients_, bdvID);
   }

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 30 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 55 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 8  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 0  * COIN);

   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec_1[0], bdm), 12 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec_2[0], bdm), 15 * COIN);

   //spend 18 back to wlt, split change among the 2

   //get utxo list for spend value
   auto unspentVec_1 = DBTestUtils::getZCUTXOs(bdm, {hashVec_1[0]});
   auto unspentVec_2 = DBTestUtils::getZCUTXOs(bdm, {hashVec_2[0]});

   BinaryData serializedSignerState;
   {
      //create first signer, set outpoint from wlt_1 and change to wlt_1
      auto spendVal = 8 * COIN;
      Signer signer2;
      signer2.setFlags(SCRIPT_VERIFY_SEGWIT);

      //create feed from asset wallet 1

      //create wlt_1 spenders
      auto _assetFeed = std::make_shared<ResolverFeed_AssetWalletSingle>(assetWlt_1);
      uint64_t total = 0;
      for (auto& utxo : unspentVec_1) {
         total += utxo.getAmount();
         signer2.addSpender(getSpenderPtr(utxo));
      }

      //spend 18 to addrB, use P2PKH
      auto recipient2 = std::make_shared<Recipient_P2PKH>(
         TestChain::scrAddrB.getSliceCopy(1, 20), 18 * COIN);
      signer2.addRecipient(recipient2);

      //change back to wlt_1
      if (total > spendVal) {
         //spend 4 to p2pkh script hash
         signer2.addRecipient(addrVec_1[1]->getRecipient(total - spendVal));
      }

      signer2.setFeed(_assetFeed);
      signer2.resolvePublicData();

      {
         auto assetID = assetWlt_1->getAssetIDForScrAddr(
            (*addrVec_1.begin())->getPrefixedHash());
         auto accountPtr = assetWlt_1->getAccountForID(
            assetID.first.getAddressAccountId());

         EXPECT_NE(signer2.getTxInCount(), 0ULL) ;
         for (unsigned i=0; i<signer2.getTxInCount(); i++) {
            auto spender = signer2.getSpender(i);
            auto bip32Paths = spender->getBip32Paths();
            EXPECT_FALSE(bip32Paths.empty());

            for (const auto& pathData : bip32Paths) {
               EXPECT_TRUE(accountPtr->hasBip32Path(pathData.second));
            }
         }
      }

      //spender resolved state should be seralized along
      serializedSignerState = std::move(signer2.serializeState());
   }

   BinaryData unsignedTxRaw, unsignedHash;
   {
      //serialize signer 2, deser with signer3 and populate with outpoint and
      //change from wlt_2
      auto spendVal = 10 * COIN;
      Signer signer3;
      signer3.deserializeState(serializedSignerState);

      //add spender from wlt_2
      uint64_t total = 0;
      for (auto& utxo : unspentVec_2) {
         total += utxo.getAmount();
         auto spender = getSpenderPtr(utxo);
         spender->setSequence(UINT32_MAX - 2);
         signer3.addSpender(spender);
      }

      //set change
      if (total > spendVal) {
         //spend 4 to p2pkh script hash
         signer3.addRecipient(addrVec_2[1]->getRecipient(total - spendVal));
      }

      //get txid & unsigned tx, should be valid
      auto _assetFeed = std::make_shared<ResolverFeed_AssetWalletSingle>(assetWlt_2);
      signer3.setFeed(_assetFeed);
      unsignedHash = signer3.getTxId();
      unsignedTxRaw = signer3.serializeUnsignedTx();

      //spender resolved state should be seralized along
      serializedSignerState = std::move(signer3.serializeState());

      EXPECT_TRUE(signer3.isResolved());
   }

   auto assetFeed2 = std::make_shared<ResolverFeed_AssetWalletSingle>(assetWlt_1);
   auto assetFeed3 = std::make_shared<ResolverFeed_AssetWalletSingle>(assetWlt_2);

   //deser to new signer, this time populate with feed and utxo from wlt_1
   Signer signer4;
   signer4.setFeed(assetFeed2);
   for (auto& utxo : unspentVec_1) {
      signer4.addSpender(getSpenderPtr(utxo));
   }

   signer4.deserializeState(serializedSignerState);
   {
      auto lock = assetWlt_1->lockDecryptedContainer({});
      signer4.sign();
   }

   EXPECT_FALSE(signer4.verify());
   EXPECT_TRUE(signer4.isResolved());

   //deser from same state into wlt_2 signer
   Signer signer5;

   //in this case, we can't set the utxos first then deser the state, as it would break
   //utxo ordering. we have to deser first, then populate utxos
   signer5.deserializeState(serializedSignerState);

   for (auto& utxo : unspentVec_2) {
      UTXO entry(utxo.amount, utxo.txHeight, utxo.txIndex, utxo.txOutIndex,
         std::move(utxo.txHash), std::move(utxo.script));
      signer5.populateUtxo(entry);
   }

   //finally set the feed
   signer5.setFeed(assetFeed3);
   {
      auto lock = assetWlt_2->lockDecryptedContainer({});
      signer5.sign();
   }

   EXPECT_FALSE(signer5.verify());

   //now serialize both signers into the final signer, verify and broadcast
   Signer signer6;
   signer6.deserializeState(signer4.serializeState());
   signer6.deserializeState(signer5.serializeState());

   ASSERT_TRUE(signer6.isSigned());
   EXPECT_TRUE(signer6.verify());

   //try again in the opposite order, that should not matter
   Signer signer7;
   signer7.deserializeState(signer5.serializeState());
   signer7.deserializeState(signer4.serializeState());

   ASSERT_TRUE(signer7.isSigned());
   EXPECT_TRUE(signer7.verify());

   auto tx1 = signer7.serializeSignedTx();

   //broadcast the last one
   DBTestUtils::ZcVector zcVec;
   zcVec.push_back(tx1, 15000000);

   DBTestUtils::pushNewZc(theBDMt_, zcVec);
   DBTestUtils::waitOnNewZcSignal(clients_, bdvID);

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 48 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 55 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 8  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 0  * COIN);

   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec_1[0], bdm), 0 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec_1[1], bdm), 4 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec_2[0], bdm), 0 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec_2[1], bdm), 5 * COIN);

   //compare hashes with unsigned counterparts
   Tx unsignedTx(unsignedTxRaw);
   EXPECT_EQ(unsignedTx.getThisHash(), unsignedHash);
   EXPECT_EQ(unsignedTx.getThisHash(), signer7.getTxId());
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(SignerTest, SpendTest_MultipleSigners_ParallelSigning_GetUnsignedTx_Nested)
{
   TestUtils::setBlocks({ "0", "1", "2", "3" }, blk0dat_);

   initBDM();
   clients_->init();
   theBDMt_->start(Config::DBSettings::initMode());
   ASSERT_EQ(theBDMt_->bdm()->waitUntilReady(5s), BDMState::Ready);
   auto bdm = theBDMt_->bdm();
   auto bdvID = DBTestUtils::registerBDV(
      clients_, Config::BitcoinSettings::getMagicBytes());

   std::vector<BinaryData> scrAddrVec {
      TestChain::scrAddrA,
      TestChain::scrAddrB,
      TestChain::scrAddrC,
      TestChain::scrAddrD,
      TestChain::scrAddrE
   };
   Wallets::IO::CreateWalletParams params{
      homedir_,
      Passphrase::SetNew{1ms, 0, {}},
      Passphrase::SetNew{1ms, 0, {}},
      nullptr, 3
   };

   //// create 2 assetWlt ////
   std::unique_ptr<Seeds::ClearTextSeed> seed1(
      new Seeds::ClearTextSeed_BIP32(
         Seeds::SeedType::BIP32_Structured));
   auto assetWlt_1 = Wallets::AssetWallet_Single::createFromSeed(
      std::move(seed1), params);

   std::unique_ptr<Seeds::ClearTextSeed> seed2(
      new Seeds::ClearTextSeed_Armory());
   auto assetWlt_2 = Wallets::AssetWallet_Single::createFromSeed(
      std::move(seed2), params);

   //register with db
   auto addr_type_nested_p2sh = AddressEntryType(
      AddressEntryType::P2WPKH | AddressEntryType::P2SH);
   std::vector<std::shared_ptr<AddressEntry>> addrVec_1;
   addrVec_1.push_back(assetWlt_1->getNewAddress(AddressEntryType::P2WPKH));
   addrVec_1.push_back(assetWlt_1->getNewAddress(AddressEntryType::P2WPKH));
   addrVec_1.push_back(assetWlt_1->getNewAddress(AddressEntryType::P2WPKH));

   std::vector<BinaryData> hashVec_1;
   for (auto addrPtr : addrVec_1) {
      hashVec_1.push_back(addrPtr->getPrefixedHash());
   }

   std::vector<std::shared_ptr<AddressEntry>> addrVec_2;
   addrVec_2.push_back(assetWlt_2->getNewAddress(addr_type_nested_p2sh));
   addrVec_2.push_back(assetWlt_2->getNewAddress(addr_type_nested_p2sh));
   addrVec_2.push_back(assetWlt_2->getNewAddress(addr_type_nested_p2sh));

   std::vector<BinaryData> hashVec_2;
   for (auto addrPtr : addrVec_2) {
      hashVec_2.push_back(addrPtr->getPrefixedHash());
   }

   DBTestUtils::registerWallet(clients_, bdvID, scrAddrVec, "wallet1",
      false);
   DBTestUtils::registerWallet(clients_, bdvID, hashVec_1, assetWlt_1->getID(),
      false);
   DBTestUtils::registerWallet(clients_, bdvID, hashVec_2, assetWlt_2->getID(),
      false);
   auto bdvPtr = DBTestUtils::getBDV(clients_, bdvID);

   //wait on signals
   DBTestUtils::goOnline(clients_, bdvID);
   DBTestUtils::waitOnBDVReady(clients_, bdvID);

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 30 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 55 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 5  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 30 * COIN);

   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec_1[0], bdm), 0 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec_2[0], bdm), 0 * COIN);

   {
      ////spend 12 to wlt_1, 15 to wlt_2 from wlt
      ////send rest back to scrAddrA

      auto spendVal = 27 * COIN;
      Signer signer;

      //instantiate resolver feed overloaded object
      auto feed = std::make_shared<ResolverUtils::TestResolverFeed>();
      feed->addPrivKey(TestChain::privKeyAddrB.getRef());
      feed->addPrivKey(TestChain::privKeyAddrC.getRef());
      feed->addPrivKey(TestChain::privKeyAddrD.getRef());
      feed->addPrivKey(TestChain::privKeyAddrE.getRef());

      //get utxo list for spend value
      auto unspentVec = DBTestUtils::getUTXOsForScrAddrs(bdm, {
         TestChain::scrAddrB,
         TestChain::scrAddrC,
         TestChain::scrAddrD,
         TestChain::scrAddrE
      });

      std::vector<UTXO> utxoVec;
      uint64_t tval = 0;
      auto utxoIter = unspentVec.begin();
      while (utxoIter != unspentVec.end()) {
         tval += utxoIter->getAmount();
         utxoVec.push_back(*utxoIter);

         if (tval > spendVal) {
            break;
         }
         ++utxoIter;
      }

      //create script spender objects
      uint64_t total = 0;
      for (auto& utxo : utxoVec) {
         total += utxo.getAmount();
         signer.addSpender(getSpenderPtr(utxo));
      }

      //spend 12 to p2pkh script hash
      signer.addRecipient(addrVec_1[0]->getRecipient(12 * COIN));

      //spend 15 to p2pkh script hash
      signer.addRecipient(addrVec_2[0]->getRecipient(15 * COIN));

      if (total > spendVal) {
         //change to scrAddrD, no fee
         auto changeVal = total - spendVal;
         auto recipientChange = std::make_shared<Recipient_P2PKH>(
            TestChain::scrAddrD.getSliceCopy(1, 20), changeVal);
         signer.addRecipient(recipientChange);
      }

      //sign, verify then broadcast
      signer.setFeed(feed);
      signer.sign();
      EXPECT_TRUE(signer.verify());

      DBTestUtils::ZcVector zcVec;
      zcVec.push_back(signer.serializeSignedTx(), 14000000);

      DBTestUtils::pushNewZc(theBDMt_, zcVec);
      DBTestUtils::waitOnNewZcSignal(clients_, bdvID);
   }

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 30 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 55 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 8  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 0  * COIN);

   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec_1[0], bdm), 12 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec_2[0], bdm), 15 * COIN);

   //spend 18 back to wlt, split change among the 2

   //get utxo list for spend value
   auto unspentVec_1 = DBTestUtils::getZCUTXOs(bdm, {hashVec_1[0]});
   auto unspentVec_2 = DBTestUtils::getZCUTXOs(bdm, {hashVec_2[0]});

   BinaryData serializedSignerState;
   {
      //create first signer, set outpoint from wlt_1 and change to wlt_1
      auto spendVal = 8 * COIN;
      Signer signer2;
      signer2.setFlags(SCRIPT_VERIFY_SEGWIT);

      //create feed from asset wallet 1

      //create wlt_1 spenders
      auto _assetFeed = std::make_shared<ResolverFeed_AssetWalletSingle>(assetWlt_1);
      uint64_t total = 0;
      for (auto& utxo : unspentVec_1) {
         total += utxo.getAmount();
         signer2.addSpender(getSpenderPtr(utxo));
      }

      //spend 18 to addrB, use P2PKH
      auto recipient2 = std::make_shared<Recipient_P2PKH>(
         TestChain::scrAddrB.getSliceCopy(1, 20), 18 * COIN);
      signer2.addRecipient(recipient2);

      //change back to wlt_1
      if (total > spendVal) {
         //spend 4 to p2pkh script hash
         signer2.addRecipient(addrVec_1[1]->getRecipient(total - spendVal));
      }

      {
         EXPECT_NE(signer2.getTxInCount(), 0U);
         for (unsigned i=0; i<signer2.getTxInCount(); i++) {
            auto spender = signer2.getSpender(i);
            auto bip32Paths = spender->getBip32Paths();
            EXPECT_TRUE(bip32Paths.empty());
         }
      }

      signer2.setFeed(_assetFeed);
      signer2.resolvePublicData();
      EXPECT_TRUE(signer2.isResolved());

      {
         auto assetID = assetWlt_1->getAssetIDForScrAddr(
            (*addrVec_1.begin())->getPrefixedHash());
         auto accountPtr = assetWlt_1->getAccountForID(
            assetID.first.getAddressAccountId());

         EXPECT_NE(signer2.getTxInCount(), 0U);
         for (unsigned i=0; i<signer2.getTxInCount(); i++) {
            auto spender = signer2.getSpender(i);
            auto bip32Paths = spender->getBip32Paths();
            EXPECT_FALSE(bip32Paths.empty());

            for (const auto& pathData : bip32Paths) {
               EXPECT_TRUE(accountPtr->hasBip32Path(pathData.second));
            }
         }
      }
      //spender resolved state should be seralized along
      serializedSignerState = std::move(signer2.serializeState());
   }

   BinaryData unsignedTxRaw, unsignedHash;
   {
      //deser signer2 state in signer3 and populate with outpoint and
      //change from wlt_2
      auto spendVal = 10 * COIN;
      Signer signer3;
      signer3.setFlags(SCRIPT_VERIFY_SEGWIT);
      signer3.deserializeState(serializedSignerState);

      //add spender from wlt_2
      uint64_t total = 0;
      for (auto& utxo : unspentVec_2) {
         total += utxo.getAmount();
         signer3.addSpender(getSpenderPtr(utxo));
      }

      //set change
      if (total > spendVal) {
         //spend 4 to p2pkh script hash
         signer3.addRecipient(addrVec_2[1]->getRecipient(total - spendVal));
      }

      //get txid & unsigned tx, should be valid now
      auto _assetFeed = std::make_shared<ResolverFeed_AssetWalletSingle>(assetWlt_2);
      signer3.setFeed(_assetFeed);
      EXPECT_FALSE(signer3.isResolved());
      unsignedHash = signer3.getTxId();
      unsignedTxRaw = signer3.serializeUnsignedTx();
      EXPECT_TRUE(signer3.isResolved());

      //spender resolved state should be seralized along
      serializedSignerState = std::move(signer3.serializeState());
   }

   auto assetFeed2 = std::make_shared<ResolverFeed_AssetWalletSingle>(assetWlt_1);
   auto assetFeed3 = std::make_shared<ResolverFeed_AssetWalletSingle>(assetWlt_2);

   //deser to new signer, this time populate with feed and utxo from wlt_1
   Signer signer4;
   signer4.setFlags(SCRIPT_VERIFY_SEGWIT);
   signer4.setFeed(assetFeed2);

   for (auto& utxo : unspentVec_1) {
      signer4.addSpender(getSpenderPtr(utxo));
   }

   signer4.deserializeState(serializedSignerState);
   EXPECT_TRUE(signer4.isResolved());

   {
      signer4.setFeed(assetFeed2);
      auto lock = assetWlt_1->lockDecryptedContainer({});
      signer4.sign();
   }

   EXPECT_FALSE(signer4.verify());
   EXPECT_TRUE(signer4.isResolved());
   EXPECT_FALSE(signer4.isSigned());

   auto checkInputsAreSigned = [](
      const Signer& signer,
      const std::vector<UTXO>& utxoVec)->bool
   {
      EXPECT_EQ(signer.getTxInCount(), 2U);
      std::set<unsigned> spenderIndexes;

      for (unsigned i=0; i<utxoVec.size(); i++) {
         const auto& utxo = utxoVec[i];
         for (unsigned y=0; y<signer.getTxInCount(); y++) {
            auto spender = signer.getSpender(y);
            if (spender->getOutputHash() == utxo.txHash &&
               spender->getOutputIndex() == utxo.txOutIndex) {
               spenderIndexes.emplace(y);
               break;
            }
         }
      }

      if (spenderIndexes.size() != utxoVec.size()) {
         return false;
      }

      auto evalSignState = signer.evaluateSignedState();
      for (const auto& spenderId : spenderIndexes) {
         const auto& inputEvalState =
            evalSignState.getSignedStateForInput(spenderId);
         if (inputEvalState.getM() != 1 || !inputEvalState.isValid()) {
            return false;
         }
      }

      return true;
   };
   ASSERT_TRUE(checkInputsAreSigned(signer4, unspentVec_1));

   //deser from same state into wlt_2 signer
   Signer signer5;

   //in this case, we can't set the utxos first then deser the state, as it would break
   //utxo ordering. we have to deser first, then populate utxos
   signer5.deserializeState(serializedSignerState);

   auto unspentVec_2Copy = unspentVec_2;
   for (auto& utxo : unspentVec_2) {
      UTXO entry(utxo.amount, utxo.txHeight, utxo.txIndex, utxo.txOutIndex,
         std::move(utxo.txHash), std::move(utxo.script));
      signer5.populateUtxo(entry);
   }

   //finally set the feed
   signer5.setFeed(assetFeed3);
   {
      auto lock = assetWlt_2->lockDecryptedContainer({});
      signer5.sign();
   }

   EXPECT_FALSE(signer5.verify());
   EXPECT_TRUE(signer5.isResolved());
   ASSERT_TRUE(checkInputsAreSigned(signer5, unspentVec_2Copy));

   //now serialize both signers into the final signer, verify and broadcast
   Signer signer6;
   signer6.deserializeState(signer4.serializeState());
   signer6.deserializeState(signer5.serializeState());

   EXPECT_TRUE(signer6.isSigned());
   EXPECT_TRUE(signer6.verify());

   //try again in the opposite order, that should not matter
   Signer signer7;
   signer7.deserializeState(signer5.serializeState());
   signer7.deserializeState(signer4.serializeState());

   EXPECT_TRUE(signer7.isSigned());
   EXPECT_TRUE(signer7.verify());
   auto tx1 = signer7.serializeSignedTx();

   //broadcast the last one
   DBTestUtils::ZcVector zcVec;
   zcVec.push_back(tx1, 15000000);

   DBTestUtils::pushNewZc(theBDMt_, zcVec);
   DBTestUtils::waitOnNewZcSignal(clients_, bdvID);

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 48 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 55 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 8  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 0  * COIN);

   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec_1[0], bdm), 0 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec_1[1], bdm), 4 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec_2[0], bdm), 0 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec_2[1], bdm), 5 * COIN);

   //compare hashes with unsigned counterparts
   Tx unsignedTx(unsignedTxRaw);
   EXPECT_EQ(unsignedTx.getThisHash(), unsignedHash);
   EXPECT_EQ(unsignedTx.getThisHash(), signer7.getTxId());
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(SignerTest, GetUnsignedTxId)
{
   auto locktime = 1946132849;
   TestUtils::setBlocks({ "0", "1", "2", "3" }, blk0dat_);

   initBDM();
   clients_->init();
   theBDMt_->start(Config::DBSettings::initMode());
   ASSERT_EQ(theBDMt_->bdm()->waitUntilReady(5s), BDMState::Ready);
   auto bdm = theBDMt_->bdm();
   auto bdvID = DBTestUtils::registerBDV(
      clients_, Config::BitcoinSettings::getMagicBytes());

   std::vector<BinaryData> scrAddrVec {
      TestChain::scrAddrA,
      TestChain::scrAddrB,
      TestChain::scrAddrC,
      TestChain::scrAddrD,
      TestChain::scrAddrE
   };

   Wallets::IO::CreateWalletParams params{
      homedir_,
      Passphrase::SetNew{1ms, 0, {}},
      Passphrase::SetNew{1ms, 0, {}},
      nullptr, 3
   };

   //// create 2 assetWlt ////
   std::unique_ptr<Seeds::ClearTextSeed> seed1(
      new Seeds::ClearTextSeed_BIP32(
         Seeds::SeedType::BIP32_Structured));
   auto assetWlt_1 = Wallets::AssetWallet_Single::createFromSeed(
      std::move(seed1), params);

   std::unique_ptr<Seeds::ClearTextSeed> seed2(
      new Seeds::ClearTextSeed_Armory());
   auto assetWlt_2 = Wallets::AssetWallet_Single::createFromSeed(
      std::move(seed2), params);

   //register with db
   std::vector<std::shared_ptr<AddressEntry>> addrVec_1;
   addrVec_1.push_back(assetWlt_1->getNewAddress());
   addrVec_1.push_back(assetWlt_1->getNewAddress());
   addrVec_1.push_back(assetWlt_1->getNewAddress());

   std::vector<BinaryData> hashVec_1;
   for (auto addrPtr : addrVec_1) {
      hashVec_1.push_back(addrPtr->getPrefixedHash());
   }

   std::vector<std::shared_ptr<AddressEntry>> addrVec_2;
   auto addr_type_nested_p2sh = AddressEntryType(
      AddressEntryType::P2WPKH | AddressEntryType::P2SH);
   addrVec_2.push_back(assetWlt_2->getNewAddress(addr_type_nested_p2sh));
   addrVec_2.push_back(assetWlt_2->getNewAddress(addr_type_nested_p2sh));
   addrVec_2.push_back(assetWlt_2->getNewAddress(addr_type_nested_p2sh));

   std::vector<BinaryData> hashVec_2;
   for (auto addrPtr : addrVec_2) {
      hashVec_2.push_back(addrPtr->getPrefixedHash());
   }

   DBTestUtils::registerWallet(clients_, bdvID, scrAddrVec, "wallet1",
      false);
   DBTestUtils::registerWallet(clients_, bdvID, hashVec_1, assetWlt_1->getID(),
      false);
   DBTestUtils::registerWallet(clients_, bdvID, hashVec_2, assetWlt_2->getID(),
      false);
   auto bdvPtr = DBTestUtils::getBDV(clients_, bdvID);

   //wait on signals
   DBTestUtils::goOnline(clients_, bdvID);
   DBTestUtils::waitOnBDVReady(clients_, bdvID);

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 30 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 55 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 5  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 30 * COIN);

   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec_1[0], bdm), 0 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec_2[0], bdm), 0 * COIN);

   BinaryData supportingTx;
   {
      ////spend 12 to wlt_1, 15 to wlt_2 from wlt
      ////send rest back to scrAddrA

      auto spendVal = 27 * COIN;
      Signer signer;

      //instantiate resolver feed overloaded object
      auto feed = std::make_shared<ResolverUtils::TestResolverFeed>();
      feed->addPrivKey(TestChain::privKeyAddrB.getRef());
      feed->addPrivKey(TestChain::privKeyAddrC.getRef());
      feed->addPrivKey(TestChain::privKeyAddrD.getRef());
      feed->addPrivKey(TestChain::privKeyAddrE.getRef());

      //get utxo list for spend value
      auto unspentVec = DBTestUtils::getUTXOsForScrAddrs(bdm, {
         TestChain::scrAddrB,
         TestChain::scrAddrC,
         TestChain::scrAddrD,
         TestChain::scrAddrE
      });

      std::vector<UTXO> utxoVec;
      uint64_t tval = 0;
      auto utxoIter = unspentVec.begin();
      while (utxoIter != unspentVec.end()) {
         tval += utxoIter->getAmount();
         utxoVec.push_back(*utxoIter);

         if (tval > spendVal) {
            break;
         }
         ++utxoIter;
      }

      //create script spender objects
      uint64_t total = 0;
      for (auto& utxo : utxoVec) {
         total += utxo.getAmount();
         signer.addSpender(getSpenderPtr(utxo));
      }

      //spend 12 to p2pkh script hash
      signer.addRecipient(addrVec_1[0]->getRecipient(12 * COIN));

      //spend 15 to p2pkh script hash
      signer.addRecipient(addrVec_2[0]->getRecipient(15 * COIN));

      if (total > spendVal) {
         //change to scrAddrD, no fee
         auto changeVal = total - spendVal;
         auto recipientChange = std::make_shared<Recipient_P2PKH>(
            TestChain::scrAddrD.getSliceCopy(1, 20), changeVal);
         signer.addRecipient(recipientChange);
      }

      try {
         //shouldn't be able to get txid on legacy unsigned tx
         signer.setFeed(feed);
         signer.getTxId();
         EXPECT_TRUE(false);
      }
      catch (const std::exception&) {}

      try {
         //set a lock time, check it's encoded correctly
         signer.setLockTime(locktime);
         auto unsignedTx = signer.serializeUnsignedTx();

         Tx tx(unsignedTx);
         EXPECT_EQ(tx.getLockTime(), locktime);
      }
      catch (const std::exception&) {
         EXPECT_TRUE(false);
      }

      //sign, verify then broadcast
      signer.sign();
      EXPECT_TRUE(signer.verify());
      supportingTx = signer.serializeSignedTx();

      DBTestUtils::ZcVector zcVec;
      zcVec.push_back(supportingTx, 14000000);

      DBTestUtils::pushNewZc(theBDMt_, zcVec);
      DBTestUtils::waitOnNewZcSignal(clients_, bdvID);
   }

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 30 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 55 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 8  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 0  * COIN);

   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec_1[0], bdm), 12 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec_2[0], bdm), 15 * COIN);

   auto unspentVec_1 = DBTestUtils::getZCUTXOs(bdm, {hashVec_1[0]});
   auto unspentVec_2 = DBTestUtils::getZCUTXOs(bdm, {hashVec_2[0]});

   BinaryData serializedSignerState;
   {
      //create first signer, set outpoint from wlt_1 and change to wlt_1
      auto spendVal = 18 * COIN;
      Signer signer2;
      signer2.setFlags(SCRIPT_VERIFY_SEGWIT);

      //create feed from asset wallet 1

      //create wlt_1 spenders
      uint64_t total = 0;
      for (auto& utxo : unspentVec_1) {
         total += utxo.getAmount();
         signer2.addSpender(
            std::make_shared<ScriptSpender>(
               utxo.getTxHash(), utxo.getTxOutIndex()));
      }

      //spend 18 to addrB, use P2PKH
      auto recipient2 = std::make_shared<Recipient_P2PKH>(
         TestChain::scrAddrB.getSliceCopy(1, 20), 18 * COIN);
      signer2.addRecipient(recipient2);

      //change back to wlt_1
      if (total > spendVal) {
         //spend 4 to p2pkh script hash
         signer2.addRecipient(addrVec_1[1]->getRecipient(total - spendVal));
      }

      //locktime deser test
      {
         signer2.setLockTime(++locktime);
         auto unsignedTx = signer2.serializeUnsignedTx(true);

         Tx tx(unsignedTx);
         EXPECT_EQ(tx.getLockTime(), locktime);
      }
      serializedSignerState = std::move(signer2.serializeState());
   }

   {
      //serialize signer 2, deser with signer3 and populate with outpoint and 
      //change from wlt_2
      auto spendVal = 10 * COIN;
      Signer signer3;
      signer3.deserializeState(serializedSignerState);

      //add spender from wlt_2
      uint64_t total = 0;
      for (auto& utxo : unspentVec_2) {
         total += utxo.getAmount();
         signer3.addSpender(
            std::make_shared<ScriptSpender>(
               utxo.getTxHash(), utxo.getTxOutIndex()));
      }

      //set change
      if (total > spendVal) {
         //spend 4 to p2pkh script hash
         signer3.addRecipient(addrVec_2[1]->getRecipient(total - spendVal));
      }

      //locktime deser test
      {
         auto unsignedTx = signer3.serializeUnsignedTx(true);

         Tx tx(unsignedTx);
         EXPECT_EQ(tx.getLockTime(), locktime);
      }
      serializedSignerState = std::move(signer3.serializeState());
   }

   auto assetFeed2 = std::make_shared<ResolverFeed_AssetWalletSingle>(assetWlt_1);
   auto assetFeed3 = std::make_shared<ResolverFeed_AssetWalletSingle>(assetWlt_2);

   //deser to new signer, this time populate with feed and utxo from wlt_1
   Signer signer4;
   signer4.deserializeState(serializedSignerState);
   signer4.addSupportingTx(supportingTx);
   signer4.setFeed(assetFeed2);

   {
      auto unsignedTx = signer4.serializeUnsignedTx(true);

      Tx tx(unsignedTx);
      EXPECT_EQ(tx.getLockTime(), locktime);

      auto lock = assetWlt_1->lockDecryptedContainer({});
      signer4.sign();
   }

   {
      auto mainAccountID = assetWlt_1->getMainAccountID();
      auto mainAccount = assetWlt_1->getAccountForID(mainAccountID);

      EXPECT_NE(signer4.getTxInCount(), 0U);
      for (unsigned i=0; i<signer4.getTxInCount(); i++) {
         auto spender = signer4.getSpender(i);
         auto bip32Paths = spender->getBip32Paths();
         if (i < unspentVec_1.size()) {
            EXPECT_FALSE(bip32Paths.empty());
            for (const auto& pathData : bip32Paths) {
               EXPECT_TRUE(mainAccount->hasBip32Path(pathData.second));
            }
         } else {
            EXPECT_TRUE(bip32Paths.empty());
         }
      }
   }

   EXPECT_FALSE(signer4.verify());
   EXPECT_FALSE(signer4.isResolved());
   EXPECT_FALSE(signer4.isSigned());

   //should fail to get txid
   try {
      signer4.getTxId();
      EXPECT_TRUE(false);
   } catch (...) {}

   //deser from same state into wlt_2 signer
   Signer signer5;

   //in this case, we can't set the utxos first then deser the state, as it would break
   //utxo ordering. we have to deser first, then populate utxos
   signer5.deserializeState(signer4.serializeState());

   //should fail since second spender isn't resolved and we lack a feed
   try {
      signer5.getTxId();
      EXPECT_TRUE(false);
   } catch (...) {}

   //set the feed
   signer5.setFeed(assetFeed3);

   //tx should be unsigned
   EXPECT_FALSE(signer5.verify());

   //should produce valid txid without signing
   BinaryData txid;
   try {
      auto unsignedTx = signer5.serializeUnsignedTx();

      Tx tx(unsignedTx);
      EXPECT_EQ(tx.getLockTime(), locktime);

      txid = signer5.getTxId();
   } catch (...) {
      EXPECT_TRUE(false);
   }

   //producing a txid should not change the signer status from unsigned to signed
   EXPECT_FALSE(signer5.verify());

   {
      auto lock = assetWlt_2->lockDecryptedContainer({});
      signer5.sign();
   }

   EXPECT_TRUE(signer5.verify());

   //check txid pre sig with txid post sig
   EXPECT_EQ(txid, signer5.getTxId());
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(SignerTest, Wallet_SpendTest_Nested_P2WPKH)
{
   TestUtils::setBlocks({ "0", "1", "2", "3" }, blk0dat_);

   initBDM();
   clients_->init();
   theBDMt_->start(Config::DBSettings::initMode());
   ASSERT_EQ(theBDMt_->bdm()->waitUntilReady(5s), BDMState::Ready);
   auto bdm = theBDMt_->bdm();
   auto bdvID = DBTestUtils::registerBDV(
      clients_, Config::BitcoinSettings::getMagicBytes());

   std::vector<BinaryData> scrAddrVec {
      TestChain::scrAddrA,
      TestChain::scrAddrB,
      TestChain::scrAddrC,
      TestChain::scrAddrD,
      TestChain::scrAddrE
   };

   //// create assetWlt ////
   Wallets::IO::CreateWalletParams params{
      homedir_,
      Passphrase::SetNew{1ms, 0, {}},
      Passphrase::SetNew{1ms, 0, {}},
      nullptr, 0
   };

   //create empty bip32 wallet
   std::unique_ptr<Seeds::ClearTextSeed> seed(
      new Seeds::ClearTextSeed_BIP32(
         Seeds::SeedType::BIP32_Virgin));
   auto assetWlt = Wallets::AssetWallet_Single::createFromSeed(move(seed), params);

   //add p2sh-p2wpkh account
   std::vector<unsigned> derPath = { 0x800061a5, 0x80000000 };

   Wallets::AddressAccountId accountID;
   {
      auto mainAccType =
         assetWlt->makeNewBip32AccTypeObject(derPath);
      mainAccType->setMain(true);
      mainAccType->setAddressLookup(3);
      mainAccType->setDefaultAddressType(
         AddressEntryType(AddressEntryType::P2SH | AddressEntryType::P2WPKH));
      mainAccType->addAddressType(
         AddressEntryType(AddressEntryType::P2SH | AddressEntryType::P2WPKH));

      auto lock = assetWlt->lockDecryptedContainer({});
      accountID = assetWlt->createBIP32Account(mainAccType);
   }

   //// register with db ////
   std::vector<BinaryData> addrVec;

   auto hashSet = assetWlt->getAddrHashSet();
   std::vector<BinaryData> hashVec;
   hashVec.insert(hashVec.begin(), hashSet.begin(), hashSet.end());

   DBTestUtils::registerWallet(clients_, bdvID, hashVec, assetWlt->getID(),
      false);
   DBTestUtils::registerWallet(clients_, bdvID, scrAddrVec, "wallet1",
      false);

   auto bdvPtr = DBTestUtils::getBDV(clients_, bdvID);

   //wait on signals
   DBTestUtils::goOnline(clients_, bdvID);
   DBTestUtils::waitOnBDVReady(clients_, bdvID);

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 30 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 55 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 5  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 30 * COIN);

   //check new wallet balances
   for (auto& scripthash : hashSet) {
      EXPECT_EQ(DBTestUtils::getScrAddrBalance(scripthash, bdm), 0 * COIN);
   }

   {
      ////spend 27 from wlt to assetWlt's first 2 unused addresses
      ////send rest back to scrAddrA

      auto spendVal = 27 * COIN;
      Signer signer;

      //instantiate resolver feed overloaded object
      auto feed = std::make_shared<ResolverUtils::TestResolverFeed>();
      feed->addPrivKey(TestChain::privKeyAddrB.getRef());
      feed->addPrivKey(TestChain::privKeyAddrC.getRef());
      feed->addPrivKey(TestChain::privKeyAddrD.getRef());
      feed->addPrivKey(TestChain::privKeyAddrE.getRef());

      //get utxo list for spend value
      auto unspentVec = DBTestUtils::getUTXOsForScrAddrs(bdm, {
         TestChain::scrAddrB,
         TestChain::scrAddrC,
         TestChain::scrAddrD,
         TestChain::scrAddrE
      });

      std::vector<UTXO> utxoVec;
      uint64_t tval = 0;
      auto utxoIter = unspentVec.begin();
      while (utxoIter != unspentVec.end()) {
         tval += utxoIter->getAmount();
         utxoVec.push_back(*utxoIter);

         if (tval > spendVal) {
            break;
         }
         ++utxoIter;
      }

      //create script spender objects
      uint64_t total = 0;
      for (auto& utxo : utxoVec) {
         total += utxo.getAmount();
         signer.addSpender(getSpenderPtr(utxo));
      }

      //spend 12 to addr0, nested P2WPKH
      auto addr0 = assetWlt->getNewAddress();
      signer.addRecipient(addr0->getRecipient(12 * COIN));
      addrVec.push_back(addr0->getPrefixedHash());

      //spend 15 to addr1, nested P2WPKH
      auto addr1 = assetWlt->getNewAddress();
      signer.addRecipient(addr1->getRecipient(15 * COIN));
      addrVec.push_back(addr1->getPrefixedHash());

      if (total > spendVal) {
         //change to scrAddrD, no fee
         auto changeVal = total - spendVal;
         auto recipientChange = std::make_shared<Recipient_P2PKH>(
            TestChain::scrAddrD.getSliceCopy(1, 20), changeVal);
         signer.addRecipient(recipientChange);
      }

      //sign, verify then broadcast
      signer.setFeed(feed);
      signer.sign();
      EXPECT_TRUE(signer.verify());

      DBTestUtils::ZcVector zcVec;
      zcVec.push_back(signer.serializeSignedTx(), 14000000);

      DBTestUtils::pushNewZc(theBDMt_, zcVec);
      DBTestUtils::waitOnNewZcSignal(clients_, bdvID);
   }

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 30 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 55 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 8  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 0  * COIN);

   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[0], bdm), 12 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[1], bdm), 15 * COIN);

   BinaryData signerState;
   {
      ////spend 18 back to scrAddrB, with change to addr[2]

      auto spendVal = 18 * COIN;
      Signer signer2;
      signer2.setFlags(SCRIPT_VERIFY_SEGWIT);

      //get utxo list for spend value
      auto unspentVec = DBTestUtils::getZCUTXOs(bdm, {
         addrVec[0], addrVec[1]
      });

      //create feed from asset wallet
      auto assetFeed = std::make_shared<ResolverFeed_AssetWalletSingle>(assetWlt);

      //create spenders
      uint64_t total = 0;
      for (auto& utxo : unspentVec) {
         total += utxo.getAmount();
         signer2.addSpender(getSpenderPtr(utxo));
      }

      //creates outputs
      //spend 18 to addr 0, use P2PKH
      auto recipient2 = std::make_shared<Recipient_P2PKH>(
         TestChain::scrAddrB.getSliceCopy(1, 20), spendVal);
      signer2.addRecipient(recipient2);

      if (total > spendVal) {
         //deal with change, no fee
         auto changeVal = total - spendVal;
         auto addr2 = assetWlt->getNewAddress();
         signer2.addRecipient(addr2->getRecipient(changeVal));
         addrVec.push_back(addr2->getPrefixedHash());
      }

      //sign, verify & broadcast
      {
         signer2.setFeed(assetFeed);
         signer2.resolvePublicData();
      }

      EXPECT_FALSE(signer2.verify());
      signerState = signer2.serializeState();
   }

   {
      Signer signer3;
      signer3.deserializeState(signerState);
      auto assetFeed = std::make_shared<ResolverFeed_AssetWalletSingle>(assetWlt);

      //sign, verify & broadcast
      {
         auto lock = assetWlt->lockDecryptedContainer({});
         signer3.setFeed(assetFeed);
         signer3.sign();
      }

      EXPECT_TRUE(signer3.verify());

      DBTestUtils::ZcVector zcVec2;
      zcVec2.push_back(signer3.serializeSignedTx(), 15000000);

      DBTestUtils::pushNewZc(theBDMt_, zcVec2);
      DBTestUtils::waitOnNewZcSignal(clients_, bdvID);
   }

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 48 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 55 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 8  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 0  * COIN);

   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[0], bdm), 0 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[1], bdm), 0 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[2], bdm), 9 * COIN);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(SignerTest, Wallet_SpendTest_Nested_P2WPKH_WOResolution_fromWOCopy)
{
   TestUtils::setBlocks({ "0", "1", "2", "3" }, blk0dat_);

   initBDM();
   clients_->init();
   theBDMt_->start(Config::DBSettings::initMode());
   ASSERT_EQ(theBDMt_->bdm()->waitUntilReady(5s), BDMState::Ready);
   auto bdm = theBDMt_->bdm();
   auto bdvID = DBTestUtils::registerBDV(
      clients_, Config::BitcoinSettings::getMagicBytes());

   std::vector<BinaryData> scrAddrVec {
      TestChain::scrAddrA,
      TestChain::scrAddrB,
      TestChain::scrAddrC,
      TestChain::scrAddrD,
      TestChain::scrAddrE
   };

   //// create assetWlt ////

   auto rawEntropy = Cryptography::PRNG::generateRandomStrong(32);
   std::filesystem::path woPath, wltPath;

   Wallets::IO::CreateWalletParams params{
      homedir_,
      Passphrase::SetNew{1ms, 0, {}},
      Passphrase::SetNew{1ms, 0, {}},
      nullptr, 0
   };

   Signer signer3;
   {
      //create bip32 wallet
      std::unique_ptr<Seeds::ClearTextSeed> seed(
         new Seeds::ClearTextSeed_BIP32(
            rawEntropy, Seeds::SeedType::BIP32_Virgin));
      auto assetWlt = Wallets::AssetWallet_Single::createFromSeed(move(seed), params);

      //add p2sh-p2wpkh account
      {
         std::vector<unsigned> derPath = { 0x800061a5, 0x80000000 };
         auto mainAccType =
            assetWlt->makeNewBip32AccTypeObject(derPath);
         mainAccType->setMain(true);
         mainAccType->setAddressLookup(3);
         mainAccType->setDefaultAddressType(
            AddressEntryType(AddressEntryType::P2SH | AddressEntryType::P2WPKH));
         mainAccType->addAddressType(
            AddressEntryType(AddressEntryType::P2SH | AddressEntryType::P2WPKH));

            std::set<unsigned> nodes = { 0, 1 };
         mainAccType->setNodes(nodes);
         mainAccType->setOuterAccountID(*nodes.begin());
         mainAccType->setInnerAccountID(*nodes.rbegin());

         auto lock = assetWlt->lockDecryptedContainer({});
         assetWlt->createBIP32Account(mainAccType);
      }

      //make a WO copy
      wltPath = assetWlt->getDbFilename();
      woPath = Wallets::AssetWallet::forkWatchingOnly(
         Wallets::IO::ReadOnlyFileParams{wltPath, nullptr},
         Passphrase::SetNew{1ms, 0, {}}
      );
   }
   std::filesystem::remove(wltPath);
   auto wltWO = std::dynamic_pointer_cast<Wallets::AssetWallet_Single>(
      Wallets::AssetWallet::loadMainWalletFromFile(
         Wallets::IO::ReadOnlyFileParams{woPath, nullptr}));

   //recreate empty bip32 wallet
   std::unique_ptr<Seeds::ClearTextSeed> seed(
      new Seeds::ClearTextSeed_BIP32(
         rawEntropy, Seeds::SeedType::BIP32_Virgin));
   auto emptyWlt = Wallets::AssetWallet_Single::createFromSeed(move(seed), params);

   //// register with db ////
   std::vector<BinaryData> addrVec;

   auto hashSet = wltWO->getAddrHashSet();
   std::vector<BinaryData> hashVec;
   hashVec.insert(hashVec.begin(), hashSet.begin(), hashSet.end());

   DBTestUtils::registerWallet(clients_, bdvID, hashVec, wltWO->getID(),
      false);
   DBTestUtils::registerWallet(clients_, bdvID, scrAddrVec, "wallet1",
      false);
   auto bdvPtr = DBTestUtils::getBDV(clients_, bdvID);

   //wait on signals
   DBTestUtils::goOnline(clients_, bdvID);
   DBTestUtils::waitOnBDVReady(clients_, bdvID);

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 30 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 55 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 5  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 30 * COIN);

   //check new wallet balances
   for (auto& scripthash : hashSet) {
      EXPECT_EQ(DBTestUtils::getScrAddrBalance(scripthash, bdm), 0 * COIN);
   }

   {
      ////spend 27 from wlt to assetWlt's first 2 unused addresses
      ////send rest back to scrAddrA

      auto spendVal = 27 * COIN;
      Signer signer;

      //instantiate resolver feed overloaded object
      auto feed = std::make_shared<ResolverUtils::TestResolverFeed>();
      feed->addPrivKey(TestChain::privKeyAddrB.getRef());
      feed->addPrivKey(TestChain::privKeyAddrC.getRef());
      feed->addPrivKey(TestChain::privKeyAddrD.getRef());
      feed->addPrivKey(TestChain::privKeyAddrE.getRef());

      //get utxo list for spend value
      auto unspentVec = DBTestUtils::getUTXOsForScrAddrs(bdm, {
         TestChain::scrAddrB,
         TestChain::scrAddrC,
         TestChain::scrAddrD,
         TestChain::scrAddrE
      });

      std::vector<UTXO> utxoVec;
      uint64_t tval = 0;
      auto utxoIter = unspentVec.begin();
      while (utxoIter != unspentVec.end()) {
         tval += utxoIter->getAmount();
         utxoVec.push_back(*utxoIter);

         if (tval > spendVal) {
            break;
         }
         ++utxoIter;
      }

      //create script spender objects
      uint64_t total = 0;
      for (auto& utxo : utxoVec) {
         total += utxo.getAmount();
         signer.addSpender(getSpenderPtr(utxo));
      }

      //spend 12 to addr0, nested P2WPKH
      auto addr0 = wltWO->getNewAddress();
      signer.addRecipient(addr0->getRecipient(12 * COIN));
      addrVec.push_back(addr0->getPrefixedHash());

      //spend 15 to addr1, nested P2WPKH
      auto addr1 = wltWO->getNewAddress();
      signer.addRecipient(addr1->getRecipient(15 * COIN));
      addrVec.push_back(addr1->getPrefixedHash());

      if (total > spendVal) {
         //change to scrAddrD, no fee
         auto changeVal = total - spendVal;
         auto recipientChange = std::make_shared<Recipient_P2PKH>(
            TestChain::scrAddrD.getSliceCopy(1, 20), changeVal);
         signer.addRecipient(recipientChange);
      }

      //sign, verify then broadcast
      signer.setFeed(feed);
      signer.sign();
      EXPECT_TRUE(signer.verify());

      DBTestUtils::ZcVector zcVec;
      zcVec.push_back(signer.serializeSignedTx(), 14000000);

      DBTestUtils::pushNewZc(theBDMt_, zcVec);
      DBTestUtils::waitOnNewZcSignal(clients_, bdvID);
   }

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 30 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 55 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 8  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 0  * COIN);

   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[0], bdm), 12 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[1], bdm), 15 * COIN);

   //-- resolve unsigned tx with WO wallet --//
   BinaryData signerState;
   {
      ////spend 18 back to scrAddrB, with change to addr[2]

      auto spendVal = 18 * COIN;
      Signer signer2;
      signer2.setFlags(SCRIPT_VERIFY_SEGWIT);

      //get utxo list for spend value
      auto unspentVec = DBTestUtils::getZCUTXOs(bdm, {
         addrVec[0], addrVec[1]
      });

      //create feed from asset wallet
      auto assetFeed = std::make_shared<ResolverFeed_AssetWalletSingle>(wltWO);

      //create spenders
      uint64_t total = 0;
      for (auto& utxo : unspentVec)
      {
         total += utxo.getAmount();
         signer2.addSpender(getSpenderPtr(utxo));
      }

      //creates outputs
      //spend 18 to addr 0, use P2PKH
      auto recipient2 = std::make_shared<Recipient_P2PKH>(
         TestChain::scrAddrB.getSliceCopy(1, 20), spendVal);
      signer2.addRecipient(recipient2);

      if (total > spendVal) {
         //deal with change, no fee
         auto changeVal = total - spendVal;
         auto addr2 = wltWO->getNewAddress();
         signer2.addRecipient(addr2->getRecipient(changeVal));
         addrVec.push_back(addr2->getPrefixedHash());
      }

      /*
      Merge state of signer2 into signer3. This is to check that
      resolved data merges in properly into existing spender objects
      */
      signer3.deserializeState(signer2.serializeState());

      //sign, verify & broadcast
      {
         signer2.setFeed(assetFeed);
         signer2.resolvePublicData();
      }

      EXPECT_FALSE(signer2.verify());
      signerState = signer2.serializeState();
   }

   //-- sign tx with empty wallet --//
   {
      signer3.deserializeState(signerState);
      auto assetFeed = std::make_shared<ResolverFeed_AssetWalletSingle>(emptyWlt);

      //sign, verify & broadcast
      {
         auto lock = emptyWlt->lockDecryptedContainer({});
         signer3.setFeed(assetFeed);
         signer3.sign();
      }

      EXPECT_TRUE(signer3.verify());

      DBTestUtils::ZcVector zcVec2;
      zcVec2.push_back(signer3.serializeSignedTx(), 15000000);

      DBTestUtils::pushNewZc(theBDMt_, zcVec2);
      DBTestUtils::waitOnNewZcSignal(clients_, bdvID);
   }

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 48 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 55 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 8  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 0  * COIN);

   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[0], bdm), 0 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[1], bdm), 0 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[2], bdm), 9 * COIN);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(SignerTest, Wallet_SpendTest_Nested_P2WPKH_WOResolution_fromXPub)
{
   TestUtils::setBlocks({ "0", "1", "2", "3" }, blk0dat_);

   initBDM();
   clients_->init();
   theBDMt_->start(Config::DBSettings::initMode());
   ASSERT_EQ(theBDMt_->bdm()->waitUntilReady(5s), BDMState::Ready);
   auto bdm = theBDMt_->bdm();
   auto bdvID = DBTestUtils::registerBDV(
      clients_, Config::BitcoinSettings::getMagicBytes());

   std::vector<BinaryData> scrAddrVec {
      TestChain::scrAddrA,
      TestChain::scrAddrB,
      TestChain::scrAddrC,
      TestChain::scrAddrD,
      TestChain::scrAddrE
   };
   //// create assetWlt ////

   //create empty bip32 wallet
   Wallets::IO::CreateWalletParams params{
      homedir_,
      Passphrase::SetNew{1ms, 0, {}},
      Passphrase::SetNew{1ms, 0, {}},
      nullptr, 0
   };

   auto rawEntropy = Cryptography::PRNG::generateRandomStrong(32);
   std::unique_ptr<Seeds::ClearTextSeed> seed(
      new Seeds::ClearTextSeed_BIP32(
         rawEntropy, Seeds::SeedType::BIP32_Virgin));
   auto emptyWlt = Wallets::AssetWallet_Single::createFromSeed(move(seed), params);

   //create empty WO wallet
   auto wltWO = Wallets::AssetWallet_Single::createBlank("walletWO1"sv, params);

   //derive public root
   std::vector<unsigned> derPath = { 0x800061a5, 0x80000000 };
   BIP32_Node seedNode;
   seedNode.initFromSeed(rawEntropy);
   auto seedFingerprint = seedNode.getThisFingerprint();
   for (auto& derId : derPath) {
      seedNode.derivePrivate(derId);
   }
   auto pubNode = seedNode.getPublicCopy();
   auto xpub = pubNode.getBase58();

   //add p2sh-p2wpkh account
   auto mainAccType = Accounts::AccountType_BIP32::makeFromDerPaths(
      seedFingerprint, {derPath});
   mainAccType->setRoots({{derPath, xpub}});
   mainAccType->setMain(true);
   mainAccType->setAddressLookup(3);
   mainAccType->setDefaultAddressType(
      AddressEntryType(AddressEntryType::P2SH | AddressEntryType::P2WPKH));
   mainAccType->addAddressType(
      AddressEntryType(AddressEntryType::P2SH | AddressEntryType::P2WPKH));
   auto accountID = wltWO->createBIP32Account(mainAccType);

   //// register with db ////
   std::vector<BinaryData> addrVec;
   auto hashSet = wltWO->getAddrHashSet();

   std::vector<BinaryData> hashVec;
   hashVec.insert(hashVec.begin(), hashSet.begin(), hashSet.end());

   DBTestUtils::registerWallet(clients_, bdvID, hashVec, wltWO->getID(),
      false);
   DBTestUtils::registerWallet(clients_, bdvID, scrAddrVec, "wallet1",
      false);
   auto bdvPtr = DBTestUtils::getBDV(clients_, bdvID);

   //wait on signals
   DBTestUtils::goOnline(clients_, bdvID);
   DBTestUtils::waitOnBDVReady(clients_, bdvID);

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 30 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 55 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 5  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 30 * COIN);

   //check new wallet balances
   for (auto& scripthash : hashSet) {
      EXPECT_EQ(DBTestUtils::getScrAddrBalance(scripthash, bdm), 0 * COIN);
   }

   {
      ////spend 27 from wlt to assetWlt's first 2 unused addresses
      ////send rest back to scrAddrA

      auto spendVal = 27 * COIN;
      Signer signer;

      //instantiate resolver feed overloaded object
      auto feed = std::make_shared<ResolverUtils::TestResolverFeed>();
      feed->addPrivKey(TestChain::privKeyAddrB.getRef());
      feed->addPrivKey(TestChain::privKeyAddrC.getRef());
      feed->addPrivKey(TestChain::privKeyAddrD.getRef());
      feed->addPrivKey(TestChain::privKeyAddrE.getRef());

      //get utxo list for spend value
      auto unspentVec = DBTestUtils::getUTXOsForScrAddrs(bdm, {
         TestChain::scrAddrB,
         TestChain::scrAddrC,
         TestChain::scrAddrD,
         TestChain::scrAddrE
      });

      std::vector<UTXO> utxoVec;
      uint64_t tval = 0;
      auto utxoIter = unspentVec.begin();
      while (utxoIter != unspentVec.end()) {
         tval += utxoIter->getAmount();
         utxoVec.push_back(*utxoIter);

         if (tval > spendVal) {
            break;
         }
         ++utxoIter;
      }

      //create script spender objects
      uint64_t total = 0;
      for (auto& utxo : utxoVec) {
         total += utxo.getAmount();
         signer.addSpender(getSpenderPtr(utxo));
      }

      //spend 12 to addr0, nested P2WPKH
      auto addr0 = wltWO->getNewAddress();
      signer.addRecipient(addr0->getRecipient(12 * COIN));
      addrVec.push_back(addr0->getPrefixedHash());

      //spend 15 to addr1, nested P2WPKH
      auto addr1 = wltWO->getNewAddress();
      signer.addRecipient(addr1->getRecipient(15 * COIN));
      addrVec.push_back(addr1->getPrefixedHash());

      if (total > spendVal) {
         //change to scrAddrD, no fee
         auto changeVal = total - spendVal;
         auto recipientChange = std::make_shared<Recipient_P2PKH>(
            TestChain::scrAddrD.getSliceCopy(1, 20), changeVal);
         signer.addRecipient(recipientChange);
      }

      //sign, verify then broadcast
      signer.setFeed(feed);
      signer.sign();
      EXPECT_TRUE(signer.verify());

      DBTestUtils::ZcVector zcVec;
      zcVec.push_back(signer.serializeSignedTx(), 14000000);

      DBTestUtils::pushNewZc(theBDMt_, zcVec);
      DBTestUtils::waitOnNewZcSignal(clients_, bdvID);
   }

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 30 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 55 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 8  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 0  * COIN);

   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[0], bdm), 12 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[1], bdm), 15 * COIN);

   BinaryData signerState;
   {
      ////spend 18 back to scrAddrB, with change to addr[2]

      auto spendVal = 18 * COIN;
      Signer signer2;
      signer2.setFlags(SCRIPT_VERIFY_SEGWIT);

      //get utxo list for spend value
      auto unspentVec = DBTestUtils::getZCUTXOs(bdm,
         {addrVec[0], addrVec[1]}
      );

      //create feed from asset wallet
      auto assetFeed = std::make_shared<ResolverFeed_AssetWalletSingle>(wltWO);

      //create spenders
      uint64_t total = 0;
      for (auto& utxo : unspentVec) {
         total += utxo.getAmount();
         signer2.addSpender(getSpenderPtr(utxo));
      }

      //creates outputs
      //spend 18 to addr 0, use P2PKH
      auto recipient2 = std::make_shared<Recipient_P2PKH>(
         TestChain::scrAddrB.getSliceCopy(1, 20), spendVal);
      signer2.addRecipient(recipient2);

      if (total > spendVal)
      {
         //deal with change, no fee
         auto changeVal = total - spendVal;
         auto addr2 = wltWO->getNewAddress();
         signer2.addRecipient(addr2->getRecipient(changeVal));
         addrVec.push_back(addr2->getPrefixedHash());
      }

      //sign, verify & broadcast
      {
         signer2.setFeed(assetFeed);
         signer2.resolvePublicData();
      }

      EXPECT_FALSE(signer2.verify());
      signerState = signer2.serializeState();
   }

   {
      Signer signer3;
      signer3.deserializeState(signerState);
      auto assetFeed = std::make_shared<ResolverFeed_AssetWalletSingle>(emptyWlt);

      //sign, verify & broadcast
      {
         auto lock = emptyWlt->lockDecryptedContainer({});
         signer3.setFeed(assetFeed);
         signer3.sign();
      }

      EXPECT_TRUE(signer3.verify());

      DBTestUtils::ZcVector zcVec2;
      zcVec2.push_back(signer3.serializeSignedTx(), 15000000);

      DBTestUtils::pushNewZc(theBDMt_, zcVec2);
      DBTestUtils::waitOnNewZcSignal(clients_, bdvID);
   }

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 48 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 55 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 8  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 0  * COIN);

   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[0], bdm), 0 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[1], bdm), 0 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[2], bdm), 9 * COIN);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(SignerTest, Wallet_SpendTest_Nested_P2PK)
{
   TestUtils::setBlocks({ "0", "1", "2", "3" }, blk0dat_);

   initBDM();
   clients_->init();
   theBDMt_->start(Config::DBSettings::initMode());
   ASSERT_EQ(theBDMt_->bdm()->waitUntilReady(5s), BDMState::Ready);
   auto bdm = theBDMt_->bdm();
   auto bdvID = DBTestUtils::registerBDV(
      clients_, Config::BitcoinSettings::getMagicBytes());

   std::vector<BinaryData> scrAddrVec {
      TestChain::scrAddrA,
      TestChain::scrAddrB,
      TestChain::scrAddrC,
      TestChain::scrAddrD,
      TestChain::scrAddrE
   };

   //// create assetWlt ////
   Wallets::IO::CreateWalletParams params{
      homedir_,
      Passphrase::SetNew{1ms, 0, {}},
      Passphrase::SetNew{1ms, 0, {}},
      nullptr, 3
   };
   std::unique_ptr<Seeds::ClearTextSeed> seed(
      new Seeds::ClearTextSeed_Armory());
   auto assetWlt = Wallets::AssetWallet_Single::createFromSeed(
      std::move(seed), params);

   //register with db
   std::vector<BinaryData> addrVec;

   auto hashSet = assetWlt->getAddrHashSet();
   std::vector<BinaryData> hashVec;
   hashVec.insert(hashVec.begin(), hashSet.begin(), hashSet.end());

   DBTestUtils::registerWallet(clients_, bdvID, hashVec, assetWlt->getID(),
      false);
   DBTestUtils::registerWallet(clients_, bdvID, scrAddrVec, "wallet1",
      false);
   auto bdvPtr = DBTestUtils::getBDV(clients_, bdvID);

   //wait on signals
   DBTestUtils::goOnline(clients_, bdvID);
   DBTestUtils::waitOnBDVReady(clients_, bdvID);

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 30 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 55 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 5  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 30 * COIN);

   //check new wallet balances
   for (auto& scripthash : hashSet) {
      EXPECT_EQ(DBTestUtils::getScrAddrBalance(scripthash, bdm), 0 * COIN);
   }

   {
      ////spend 27 from wlt to assetWlt's first 2 unused addresses
      ////send rest back to scrAddrA

      auto spendVal = 27 * COIN;
      Signer signer;

      //instantiate resolver feed overloaded object
      auto feed = std::make_shared<ResolverUtils::TestResolverFeed>();
      feed->addPrivKey(TestChain::privKeyAddrB.getRef());
      feed->addPrivKey(TestChain::privKeyAddrC.getRef());
      feed->addPrivKey(TestChain::privKeyAddrD.getRef());
      feed->addPrivKey(TestChain::privKeyAddrE.getRef());

      //get utxo list for spend value
      auto unspentVec = DBTestUtils::getUTXOsForScrAddrs(bdm, {
         TestChain::scrAddrB,
         TestChain::scrAddrC,
         TestChain::scrAddrD,
         TestChain::scrAddrE
      });

      std::vector<UTXO> utxoVec;
      uint64_t tval = 0;
      auto utxoIter = unspentVec.begin();
      while (utxoIter != unspentVec.end()) {
         tval += utxoIter->getAmount();
         utxoVec.push_back(*utxoIter);

         if (tval > spendVal) {
            break;
         }
         ++utxoIter;
      }

      //create script spender objects
      uint64_t total = 0;
      for (auto& utxo : utxoVec) {
         total += utxo.getAmount();
         signer.addSpender(getSpenderPtr(utxo));
      }

      //spend 12 to addr0, nested P2K
      auto addr0 = assetWlt->getNewAddress(
         AddressEntryType(AddressEntryType::P2PK | AddressEntryType::P2SH));
      signer.addRecipient(addr0->getRecipient(12 * COIN));
      addrVec.push_back(addr0->getPrefixedHash());

      //spend 15 to addr1, nested P2PK
      auto addr1 = assetWlt->getNewAddress(
         AddressEntryType(AddressEntryType::P2PK | AddressEntryType::P2SH));
      signer.addRecipient(addr1->getRecipient(15 * COIN));
      addrVec.push_back(addr1->getPrefixedHash());

      if (total > spendVal) {
         //change to scrAddrD, no fee
         auto changeVal = total - spendVal;
         auto recipientChange = std::make_shared<Recipient_P2PKH>(
            TestChain::scrAddrD.getSliceCopy(1, 20), changeVal);
         signer.addRecipient(recipientChange);
      }

      //sign, verify then broadcast
      signer.setFeed(feed);
      signer.sign();
      EXPECT_TRUE(signer.verify());

      DBTestUtils::ZcVector zcVec;
      zcVec.push_back(signer.serializeSignedTx(), 14000000);

      DBTestUtils::pushNewZc(theBDMt_, zcVec);
      DBTestUtils::waitOnNewZcSignal(clients_, bdvID);
   }

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 30 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 55 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 8  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 0  * COIN);

   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[0], bdm), 12 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[1], bdm), 15 * COIN);

   {
      ////spend 18 back to scrAddrB, with change to addr[2]

      auto spendVal = 18 * COIN;
      Signer signer2;
      signer2.setFlags(SCRIPT_VERIFY_SEGWIT);

      //get utxo list for spend value
      auto unspentVec = DBTestUtils::getZCUTXOs(bdm,
         {addrVec[0], addrVec[1]}
      );

      //create feed from asset wallet
      auto assetFeed = std::make_shared<ResolverFeed_AssetWalletSingle>(assetWlt);

      //create spenders
      uint64_t total = 0;
      for (auto& utxo : unspentVec) {
         total += utxo.getAmount();
         signer2.addSpender(getSpenderPtr(utxo));
      }

      //creates outputs
      //spend 18 to addr 0, use P2PKH
      auto recipient2 = std::make_shared<Recipient_P2PKH>(
         TestChain::scrAddrB.getSliceCopy(1, 20), spendVal);
      signer2.addRecipient(recipient2);

      if (total > spendVal) {
         //deal with change, no fee
         auto changeVal = total - spendVal;
         auto addr2 = assetWlt->getNewAddress(
            AddressEntryType(AddressEntryType::P2PK | AddressEntryType::P2SH));
         signer2.addRecipient(addr2->getRecipient(changeVal));
         addrVec.push_back(addr2->getPrefixedHash());
      }

      //add opreturn for coverage
      auto opreturn_msg = BinaryData::fromString("op_return message testing"sv);
      signer2.addRecipient(std::make_shared<Recipient_OPRETURN>(opreturn_msg));

      //sign, verify & broadcast
      {
         auto lock = assetWlt->lockDecryptedContainer({});
         signer2.setFeed(assetFeed);
         signer2.sign();
      }
      EXPECT_TRUE(signer2.verify());

      DBTestUtils::ZcVector zcVec2;
      zcVec2.push_back(signer2.serializeSignedTx(), 15000000);

      DBTestUtils::pushNewZc(theBDMt_, zcVec2);
      DBTestUtils::waitOnNewZcSignal(clients_, bdvID);
   }

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 48 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 55 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 8  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 0  * COIN);

   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[0], bdm), 0 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[1], bdm), 0 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[2], bdm), 9 * COIN);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(SignerTest, SpendTest_FromAccount_Reload)
{
   TestUtils::setBlocks({ "0", "1", "2", "3" }, blk0dat_);
   initBDM();
   clients_->init();
   theBDMt_->start(Config::DBSettings::initMode());
   ASSERT_EQ(theBDMt_->bdm()->waitUntilReady(5s), BDMState::Ready);
   auto bdm = theBDMt_->bdm();
   auto bdvID = DBTestUtils::registerBDV(
      clients_, Config::BitcoinSettings::getMagicBytes());

   std::vector<BinaryData> scrAddrVec {
      TestChain::scrAddrA,
      TestChain::scrAddrB,
      TestChain::scrAddrC,
      TestChain::scrAddrD,
      TestChain::scrAddrE
   };

   //// create assetWlt ////
   Wallets::IO::CreateWalletParams params{
      homedir_,
      Passphrase::SetNew{1ms, 0, {}},
      Passphrase::SetNew{1ms, 0, {}},
      nullptr, 0
   };
   std::unique_ptr<Seeds::ClearTextSeed> seed(
      new Seeds::ClearTextSeed_BIP32(
         Seeds::SeedType::BIP32_Virgin));
   auto assetWlt = Wallets::AssetWallet_Single::createFromSeed(move(seed), params);

   //add a bip32 account
   {
      auto root = std::dynamic_pointer_cast<Assets::AssetEntry_BIP32Root>(
         assetWlt->getRoot());
      ASSERT_NE(root, nullptr);

      auto lock = assetWlt->lockDecryptedContainer({});
      auto accTypePtr = Accounts::AccountType_BIP32::makeFromDerPaths(
         root->getSeedFingerprint(true), {{0x80000000, 0x80000000, 0, 1}});
      accTypePtr->setAddressLookup(5);
      accTypePtr->addAddressType(AddressEntryType::P2WPKH);
      accTypePtr->addAddressType(AddressEntryType(
         AddressEntryType::P2SH | AddressEntryType::P2WPKH));
      accTypePtr->setDefaultAddressType(AddressEntryType::P2WPKH);
      accTypePtr->setMain(true);

      assetWlt->createBIP32Account(accTypePtr);
   }

   //register with db
   std::vector<std::shared_ptr<AddressEntry>> addrVec;
   auto accID = assetWlt->getMainAccountID();
   addrVec.push_back(assetWlt->getNewAddress(accID, AddressEntryType::P2WPKH));
   addrVec.push_back(assetWlt->getNewAddress(accID, AddressEntryType::P2WPKH));
   addrVec.push_back(assetWlt->getNewAddress(accID, AddressEntryType::P2WPKH));

   std::vector<BinaryData> hashVec;
   for (auto addrPtr : addrVec) {
      hashVec.push_back(addrPtr->getPrefixedHash());
   }

   DBTestUtils::registerWallet(clients_, bdvID, hashVec, assetWlt->getID(),
      false);
   DBTestUtils::registerWallet(clients_, bdvID, scrAddrVec, "wallet1",
      false);
   auto bdvPtr = DBTestUtils::getBDV(clients_, bdvID);

   //wait on signals
   DBTestUtils::goOnline(clients_, bdvID);
   DBTestUtils::waitOnBDVReady(clients_, bdvID);
   EXPECT_EQ(TestUtils::getTopBlockHeightInDB(
      theBDMt_->bdm().get(), DB_SELECT::HEADERS), 3U);

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 30 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 55 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 5  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 30 * COIN);

   //check new wallet balances
   for (auto& addrPtr : addrVec) {
      EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrPtr->getPrefixedHash(), bdm), 0 * COIN);
   }

   {
      ////spend 27 from wlt to assetWlt's first 2 unused addresses
      ////send rest back to scrAddrA

      auto spendVal = 27 * COIN;
      Signer signer;

      //instantiate resolver feed overloaded object
      auto feed = std::make_shared<ResolverUtils::TestResolverFeed>();
      feed->addPrivKey(TestChain::privKeyAddrB.getRef());
      feed->addPrivKey(TestChain::privKeyAddrC.getRef());
      feed->addPrivKey(TestChain::privKeyAddrD.getRef());
      feed->addPrivKey(TestChain::privKeyAddrE.getRef());

      //get utxo list for spend value
      auto unspentVec = DBTestUtils::getUTXOsForScrAddrs(bdm, {
         TestChain::scrAddrB,
         TestChain::scrAddrC,
         TestChain::scrAddrD,
         TestChain::scrAddrE
      });

      std::vector<UTXO> utxoVec;
      uint64_t tval = 0;
      auto utxoIter = unspentVec.begin();
      while (utxoIter != unspentVec.end()) {
         tval += utxoIter->getAmount();
         utxoVec.push_back(*utxoIter);

         if (tval > spendVal) {
            break;
         }
         ++utxoIter;
      }

      //create script spender objects
      uint64_t total = 0;
      for (auto& utxo : utxoVec) {
         total += utxo.getAmount();
         signer.addSpender(getSpenderPtr(utxo));
      }

      //spend 12 to addr0, use P2WPKH
      signer.addRecipient(addrVec[0]->getRecipient(12 * COIN));

      //spend 15 to addr1, use P2WPKH
      signer.addRecipient(addrVec[1]->getRecipient(15 * COIN));

      if (total > spendVal) {
         //deal with change, no fee
         auto changeVal = total - spendVal;
         auto recipientChange = std::make_shared<Recipient_P2PKH>(
            TestChain::scrAddrD.getSliceCopy(1, 20), changeVal);
         signer.addRecipient(recipientChange);
      }

      //sign, verify then broadcast
      signer.setFeed(feed);
      signer.sign();
      EXPECT_TRUE(signer.verify());

      DBTestUtils::ZcVector zcVec;
      zcVec.push_back(signer.serializeSignedTx(), 14000000);

      DBTestUtils::pushNewZc(theBDMt_, zcVec);
      DBTestUtils::waitOnNewZcSignal(clients_, bdvID);
   }

   //destroy wallet object
   auto fName = assetWlt->getDbFilename();
   ASSERT_EQ(assetWlt.use_count(), 1);
   assetWlt.reset();

   //reload it
   auto loadedWlt = Wallets::AssetWallet::loadMainWalletFromFile(
      Wallets::IO::ReadOnlyFileParams{fName, {}});
   assetWlt = std::dynamic_pointer_cast<Wallets::AssetWallet_Single>(loadedWlt);
   auto accIdReload = assetWlt->getMainAccountID();
   ASSERT_EQ(accIdReload, accID);

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 30 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 55 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 8  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 0  * COIN);

   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[0]->getPrefixedHash(), bdm), 12 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[1]->getPrefixedHash(), bdm), 15 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[2]->getPrefixedHash(), bdm), 0 * COIN);

   {
      ////spend 18 back to scrAddrB, with change to addr2

      auto spendVal = 18 * COIN;
      Signer signer2;
      signer2.setFlags(SCRIPT_VERIFY_SEGWIT);

      //get utxo list for spend value
      auto unspentVec = DBTestUtils::getZCUTXOs(bdm, {
         addrVec[0]->getPrefixedHash(),
         addrVec[1]->getPrefixedHash(),
         addrVec[2]->getPrefixedHash()
      });

      //create feed from asset wallet
      auto assetFeed = std::make_shared<ResolverFeed_AssetWalletSingle>(assetWlt);

      //create spenders
      uint64_t total = 0;
      for (auto& utxo : unspentVec) {
         total += utxo.getAmount();
         signer2.addSpender(getSpenderPtr(utxo));
      }

      //creates outputs
      //spend 18 to scrAddrB, use P2PKH
      auto recipient2 = std::make_shared<Recipient_P2PKH>(
         TestChain::scrAddrB.getSliceCopy(1, 20), spendVal);
      signer2.addRecipient(recipient2);

      if (total > spendVal) {
         //change to new address, use P2SH-P2WPKH
         auto changeVal = total - spendVal;
         auto addr3 = assetWlt->getNewAddress(accID,
            AddressEntryType(AddressEntryType::P2SH | AddressEntryType::P2WPKH));
         signer2.addRecipient(addr3->getRecipient(changeVal));

         addrVec.push_back(addr3);
         hashVec.push_back(addr3->getPrefixedHash());
      }

      //sign, verify & broadcast
      {
         auto&& lock = assetWlt->lockDecryptedContainer({});
         signer2.setFeed(assetFeed);
         signer2.sign();
      }
      EXPECT_TRUE(signer2.verify());

      DBTestUtils::ZcVector zcVec2;
      zcVec2.push_back(signer2.serializeSignedTx(), 15000000);

      DBTestUtils::pushNewZc(theBDMt_, zcVec2);
      DBTestUtils::waitOnNewZcSignal(clients_, bdvID);
   }

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 48 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 55 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 8  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 0  * COIN);

   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[0]->getPrefixedHash(), bdm), 0 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[1]->getPrefixedHash(), bdm), 0 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[2]->getPrefixedHash(), bdm), 0 * COIN);

   //register new change address
   DBTestUtils::registerWallet(clients_, bdvID, hashVec, assetWlt->getID(),
      true);

   //bare/full node cannot track zc prior to address registration, balance will
   //show after the zc mines
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[0]->getPrefixedHash(), bdm), 0 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[1]->getPrefixedHash(), bdm), 0 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[2]->getPrefixedHash(), bdm), 0 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[3]->getPrefixedHash(), bdm), 0 * COIN);

   //mine 2 blocks
   DBTestUtils::mineNewBlock(theBDMt_, TestChain::addrC, 2);
   DBTestUtils::waitOnNewBlockSignal(clients_, bdvID);
   EXPECT_EQ(TestUtils::getTopBlockHeightInDB(
      theBDMt_->bdm().get(), DB_SELECT::HEADERS), 5U);

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 48 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 155 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 8  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 0  * COIN);

   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[0]->getPrefixedHash(), bdm), 0 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[1]->getPrefixedHash(), bdm), 0 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[2]->getPrefixedHash(), bdm), 0 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[3]->getPrefixedHash(), bdm), 9 * COIN);

   {
      //check there are no zc utxos anymore
      auto unspentVec = DBTestUtils::getZCUTXOs(bdm, {
         addrVec[0]->getPrefixedHash(),
         addrVec[1]->getPrefixedHash(),
         addrVec[2]->getPrefixedHash(),
         addrVec[3]->getPrefixedHash()
      });
      ASSERT_EQ(unspentVec.size(), 0ULL);
   }

   {
      ////clean up change address

      auto spendVal = 9 * COIN;
      Signer signer3;
      signer3.setFlags(SCRIPT_VERIFY_SEGWIT);

      //get utxo list for spend value
      auto unspentVec = DBTestUtils::getUTXOsForScrAddrs(bdm, {
         addrVec[0]->getPrefixedHash(),
         addrVec[1]->getPrefixedHash(),
         addrVec[2]->getPrefixedHash(),
         addrVec[3]->getPrefixedHash()
      });

      //create feed from asset wallet
      auto assetFeed = std::make_shared<ResolverFeed_AssetWalletSingle>(assetWlt);

      //create spenders
      uint64_t total = 0;
      for (auto& utxo : unspentVec) {
         total += utxo.getAmount();
         signer3.addSpender(getSpenderPtr(utxo));
      }

      //creates outputs
      auto recipient3 = std::make_shared<Recipient_P2PKH>(
         TestChain::scrAddrE.getSliceCopy(1, 20), spendVal);
      signer3.addRecipient(recipient3);

      EXPECT_EQ(total, spendVal);

      //sign, verify & broadcast
      {
         auto&& lock = assetWlt->lockDecryptedContainer({});
         signer3.setFeed(assetFeed);
         signer3.sign();
      }
      EXPECT_TRUE(signer3.verify());

      DBTestUtils::ZcVector zcVec3;
      zcVec3.push_back(signer3.serializeSignedTx(), 15000000);

      DBTestUtils::pushNewZc(theBDMt_, zcVec3);
      DBTestUtils::waitOnNewZcSignal(clients_, bdvID);
   }

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 48 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 155 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 8  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 9  * COIN);

   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[0]->getPrefixedHash(), bdm), 0 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[1]->getPrefixedHash(), bdm), 0 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[2]->getPrefixedHash(), bdm), 0 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[3]->getPrefixedHash(), bdm), 0 * COIN);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(SignerTest, SpendTest_BIP32_Accounts)
{
   TestUtils::setBlocks({ "0", "1", "2", "3" }, blk0dat_);

   initBDM();
   clients_->init();
   theBDMt_->start(Config::DBSettings::initMode());
   ASSERT_EQ(theBDMt_->bdm()->waitUntilReady(5s), BDMState::Ready);
   auto bdm = theBDMt_->bdm();
   auto bdvID = DBTestUtils::registerBDV(
      clients_, Config::BitcoinSettings::getMagicBytes());

   std::vector<BinaryData> scrAddrVec {
      TestChain::scrAddrA,
      TestChain::scrAddrB,
      TestChain::scrAddrC,
      TestChain::scrAddrD,
      TestChain::scrAddrE
   };

   //// create assetWlt ////

   auto passphrase = SecureBinaryData::fromString("test");
   Wallets::IO::CreateWalletParams params{
      homedir_,
      Passphrase::SetNew{1ms, 0, passphrase},
      Passphrase::SetNew{1ms, 0, {}},
      nullptr, 0
   };
   std::unique_ptr<Seeds::ClearTextSeed> seed(
      new Seeds::ClearTextSeed_BIP32(
         Seeds::SeedType::BIP32_Virgin));
   auto assetWlt = Wallets::AssetWallet_Single::createFromSeed(move(seed), params);

   auto rootBip32 = std::dynamic_pointer_cast<
      Assets::AssetEntry_BIP32Root>(assetWlt->getRoot());
   auto seedFingerprint = rootBip32->getSeedFingerprint(true);

   //salted account
   std::vector<unsigned> derPath = { 0x80000099, 0x80000001 };
   auto salt = Cryptography::PRNG::generateRandomStrong(32);
   auto saltedAccType =
      Accounts::AccountType_BIP32_Salted::makeFromDerPaths(seedFingerprint, {derPath}, salt);
   saltedAccType->setAddressLookup(5);
   saltedAccType->setDefaultAddressType(
      AddressEntryType(AddressEntryType::P2SH | AddressEntryType::P2WPKH));
   saltedAccType->addAddressType(
      AddressEntryType(AddressEntryType::P2SH | AddressEntryType::P2WPKH));


   Wallets::AddressAccountId accountID1, accountID2;
   {
      auto passphraseLbd = [&passphrase]
      (const std::set<Wallets::EncryptionKeyId>&)->Passphrase::Result
      {
         return { passphrase, true };
      };
      auto lock = assetWlt->lockDecryptedContainer(passphraseLbd);

      //salted account
      accountID1 = assetWlt->createBIP32Account(saltedAccType);

      //regular account
      std::vector<unsigned> derPath2 = { 0x80000099, 0x80000001 };
      auto mainAccType = assetWlt->makeNewBip32AccTypeObject(derPath2);
      mainAccType->setAddressLookup(5);
      mainAccType->setDefaultAddressType(
         AddressEntryType::P2WPKH);
      mainAccType->addAddressType(AddressEntryType::P2WPKH);
      accountID2 = assetWlt->createBIP32Account(mainAccType);
   }

   //register with db
   DBTestUtils::registerWallet(clients_, bdvID, scrAddrVec, "wallet1",
      false);
   auto bdvPtr = DBTestUtils::getBDV(clients_, bdvID);

   //wait on signals
   DBTestUtils::goOnline(clients_, bdvID);
   DBTestUtils::waitOnBDVReady(clients_, bdvID);
   EXPECT_EQ(TestUtils::getTopBlockHeightInDB(
      theBDMt_->bdm().get(), DB_SELECT::HEADERS), 3U);

   auto newAddr1 = assetWlt->getNewAddress(accountID1);
   auto newAddr2 = assetWlt->getNewAddress(accountID2);
   auto newAddr3 = assetWlt->getNewAddress(accountID2);

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 30 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 55 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 5  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 30 * COIN);

   {
      ////spend 27 from wlt to acc1 & acc2
      ////send rest back to scrAddrA

      auto spendVal = 27 * COIN;
      Signer signer;

      //instantiate resolver feed overloaded object
      auto feed = std::make_shared<ResolverUtils::TestResolverFeed>();
      feed->addPrivKey(TestChain::privKeyAddrB.getRef());
      feed->addPrivKey(TestChain::privKeyAddrC.getRef());
      feed->addPrivKey(TestChain::privKeyAddrD.getRef());
      feed->addPrivKey(TestChain::privKeyAddrE.getRef());

      //get utxo list for spend value
      auto unspentVec = DBTestUtils::getUTXOsForScrAddrs(bdm, {
         TestChain::scrAddrB,
         TestChain::scrAddrC,
         TestChain::scrAddrD,
         TestChain::scrAddrE
      });

      std::vector<UTXO> utxoVec;
      uint64_t tval = 0;
      auto utxoIter = unspentVec.begin();
      while (utxoIter != unspentVec.end()) {
         tval += utxoIter->getAmount();
         utxoVec.push_back(*utxoIter);

         if (tval > spendVal) {
            break;
         }
         ++utxoIter;
      }

      //create script spender objects
      uint64_t total = 0;
      for (auto& utxo : utxoVec) {
         total += utxo.getAmount();
         signer.addSpender(getSpenderPtr(utxo));
      }

      //spend spendVal to newAddr
      signer.addRecipient(newAddr1->getRecipient(14 * COIN));
      signer.addRecipient(newAddr2->getRecipient(13 * COIN));

      if (total > spendVal) {
         //deal with change, no fee
         auto changeVal = total - spendVal;
         auto recipientChange = std::make_shared<Recipient_P2PKH>(
            TestChain::scrAddrD.getSliceCopy(1, 20), changeVal);
         signer.addRecipient(recipientChange);
      }

      //sign, verify then broadcast
      signer.setFeed(feed);
      signer.sign();
      EXPECT_TRUE(signer.verify());

      DBTestUtils::ZcVector zcVec;
      zcVec.push_back(signer.serializeSignedTx(), 14000000);

      DBTestUtils::pushNewZc(theBDMt_, zcVec);
      DBTestUtils::waitOnNewZcSignal(clients_, bdvID);
   }

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 30 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 55 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 8  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 0  * COIN);

   //register new wallet
   std::vector<BinaryData> hashVec;
   hashVec.push_back(newAddr1->getPrefixedHash());
   hashVec.push_back(newAddr2->getPrefixedHash());
   hashVec.push_back(newAddr3->getPrefixedHash());

   DBTestUtils::registerWallet(clients_, bdvID, hashVec, assetWlt->getID(),
      false);

   //mine some blocks
   DBTestUtils::mineNewBlock(theBDMt_, TestChain::addrC, 2);
   DBTestUtils::waitOnNewBlockSignal(clients_, bdvID);
   EXPECT_EQ(TestUtils::getTopBlockHeightInDB(
      theBDMt_->bdm().get(), DB_SELECT::HEADERS), 5U);

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 30 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 155 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 8  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 0  * COIN);

   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec[0], bdm), 14 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec[1], bdm), 13 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec[2], bdm), 0  * COIN);

   //spend from the new addresses
   {

      auto spendVal = 27 * COIN;
      Signer signer;

      auto feed = std::make_shared<ResolverFeed_AssetWalletSingle>(assetWlt);

      //get utxo list for spend value
      auto unspentVec = DBTestUtils::getUTXOsForScrAddrs(bdm,
         {hashVec[0], hashVec[1], hashVec[2]}
      );

      std::vector<UTXO> utxoVec;
      uint64_t tval = 0;
      auto utxoIter = unspentVec.begin();
      while (utxoIter != unspentVec.end()) {
         tval += utxoIter->getAmount();
         utxoVec.push_back(*utxoIter);

         if (tval > spendVal) {
            break;
         }
         ++utxoIter;
      }

      //create script spender objects
      for (auto& utxo : utxoVec) {
         signer.addSpender(getSpenderPtr(utxo));
      }

      //spend spendVal to newAddr
      signer.addRecipient(newAddr3->getRecipient(spendVal));

      //sign, verify then broadcast
      {
         auto passlbd = [passphrase]
            (const std::set<Wallets::EncryptionKeyId>&)->Passphrase::Result
         {
            return { passphrase, true };
         };

         auto lock = assetWlt->lockDecryptedContainer(passlbd);
         signer.setFeed(feed);
         signer.sign();
      }

      EXPECT_TRUE(signer.verify());

      DBTestUtils::ZcVector zcVec;
      zcVec.push_back(signer.serializeSignedTx(), 14000000);

      DBTestUtils::pushNewZc(theBDMt_, zcVec);
      DBTestUtils::waitOnNewZcSignal(clients_, bdvID);
   }

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 30 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 155 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 8  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 0  * COIN);

   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec[0], bdm), 0 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec[1], bdm), 0 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec[2], bdm), 27 * COIN);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(SignerTest, SpendTest_FromExtendedAddress_Armory135)
{
   TestUtils::setBlocks({ "0", "1", "2", "3" }, blk0dat_);

   initBDM();
   clients_->init();
   theBDMt_->start(Config::DBSettings::initMode());
   ASSERT_EQ(theBDMt_->bdm()->waitUntilReady(5s), BDMState::Ready);
   auto bdm = theBDMt_->bdm();
   auto bdvID = DBTestUtils::registerBDV(
      clients_, Config::BitcoinSettings::getMagicBytes());

   std::vector<BinaryData> scrAddrVec {
      TestChain::scrAddrA,
      TestChain::scrAddrB,
      TestChain::scrAddrC,
      TestChain::scrAddrD,
      TestChain::scrAddrE
   };

   //// create assetWlt ////

   auto passphrase = SecureBinaryData::fromString("test");
   Wallets::IO::CreateWalletParams params{
      homedir_,
      Passphrase::SetNew{1ms, 0, passphrase},
      Passphrase::SetNew{1ms, 0, SecureBinaryData::fromString("control")},
      nullptr, 5
   };
   std::unique_ptr<Seeds::ClearTextSeed> seed(
      new Seeds::ClearTextSeed_Armory());
   auto assetWlt = Wallets::AssetWallet_Single::createFromSeed(
      move(seed), params);

   //register with db
   DBTestUtils::registerWallet(clients_, bdvID, scrAddrVec, "wallet1",
      false);
   auto bdvPtr = DBTestUtils::getBDV(clients_, bdvID);

   //wait on signals
   DBTestUtils::goOnline(clients_, bdvID);
   DBTestUtils::waitOnBDVReady(clients_, bdvID);
   EXPECT_EQ(TestUtils::getTopBlockHeightInDB(
      theBDMt_->bdm().get(), DB_SELECT::HEADERS), 3U);

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 30 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 55 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 5  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 30 * COIN);

   //grab enough addresses to trigger a lookup extention
   auto accountPtr = assetWlt->getAccountForID(assetWlt->getMainAccountID());
   auto outerAcc = accountPtr->getOuterAccount();
   EXPECT_EQ(outerAcc->getAssetCount(), 5U);

   for (unsigned i = 0; i < 15; i++) {
      assetWlt->getNewAddress();
   }
   auto newAddr = assetWlt->getNewAddress();
   EXPECT_EQ(outerAcc->getAssetCount(), 105U);

   {
      ////spend 27 from wlt to newAddr
      ////send rest back to scrAddrA

      auto spendVal = 27 * COIN;
      Signer signer;

      //instantiate resolver feed overloaded object
      auto feed = std::make_shared<ResolverUtils::TestResolverFeed>();
      feed->addPrivKey(TestChain::privKeyAddrB.getRef());
      feed->addPrivKey(TestChain::privKeyAddrC.getRef());
      feed->addPrivKey(TestChain::privKeyAddrD.getRef());
      feed->addPrivKey(TestChain::privKeyAddrE.getRef());

      //get utxo list for spend value
      auto unspentVec = DBTestUtils::getUTXOsForScrAddrs(bdm, {
         TestChain::scrAddrB,
         TestChain::scrAddrC,
         TestChain::scrAddrD,
         TestChain::scrAddrE
      });

      std::vector<UTXO> utxoVec;
      uint64_t tval = 0;
      auto utxoIter = unspentVec.begin();
      while (utxoIter != unspentVec.end()) {
         tval += utxoIter->getAmount();
         utxoVec.push_back(*utxoIter);

         if (tval > spendVal) {
            break;
         }
         ++utxoIter;
      }

      //create script spender objects
      uint64_t total = 0;
      for (auto& utxo : utxoVec) {
         total += utxo.getAmount();
         signer.addSpender(getSpenderPtr(utxo));
      }

      //spend spendVal to newAddr
      signer.addRecipient(newAddr->getRecipient(spendVal));
      if (total > spendVal) {
         //deal with change, no fee
         auto changeVal = total - spendVal;
         auto recipientChange = std::make_shared<Recipient_P2PKH>(
            TestChain::scrAddrD.getSliceCopy(1, 20), changeVal);
         signer.addRecipient(recipientChange);
      }

      //sign, verify then broadcast
      signer.setFeed(feed);
      signer.sign();
      EXPECT_TRUE(signer.verify());

      DBTestUtils::ZcVector zcVec;
      zcVec.push_back(signer.serializeSignedTx(), 14000000);

      DBTestUtils::pushNewZc(theBDMt_, zcVec);
      DBTestUtils::waitOnNewZcSignal(clients_, bdvID);
   }

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 30 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 55 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 8  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 0  * COIN);

   //register new wallet
   std::vector<BinaryData> hashVec;
   hashVec.push_back(newAddr->getPrefixedHash());
   auto newAddr2 = assetWlt->getNewAddress();
   hashVec.push_back(newAddr2->getPrefixedHash());

   DBTestUtils::registerWallet(clients_, bdvID, hashVec, assetWlt->getID(),
      false);

   //mine some blocks
   DBTestUtils::mineNewBlock(theBDMt_, TestChain::addrC, 2);
   DBTestUtils::waitOnNewBlockSignal(clients_, bdvID);
   EXPECT_EQ(TestUtils::getTopBlockHeightInDB(
      theBDMt_->bdm().get(), DB_SELECT::HEADERS), 5U);

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 30 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 155 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 8  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 0  * COIN);

   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec[0], bdm), 27 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec[1], bdm), 0  * COIN);

   //spend from the new address
   {
      //spend from the new address

      auto spendVal = 27 * COIN;
      Signer signer;

      auto feed = std::make_shared<ResolverFeed_AssetWalletSingle>(assetWlt);

      //get utxo list for spend value
      auto unspentVec = DBTestUtils::getUTXOsForScrAddrs(bdm, {
         hashVec[0], hashVec[1]
      });

      std::vector<UTXO> utxoVec;
      uint64_t tval = 0;
      auto utxoIter = unspentVec.begin();
      while (utxoIter != unspentVec.end()) {
         tval += utxoIter->getAmount();
         utxoVec.push_back(*utxoIter);

         if (tval > spendVal) {
            break;
         }
         ++utxoIter;
      }

      //create script spender objects
      for (auto& utxo : utxoVec) {
         signer.addSpender(getSpenderPtr(utxo));
      }

      //spend spendVal to newAddr
      signer.addRecipient(newAddr2->getRecipient(spendVal));

      //sign, verify then broadcast
      {
         auto passlbd = [passphrase]
            (const std::set<Wallets::EncryptionKeyId>&)->Passphrase::Result
         {
            return { passphrase, true };
         };

         auto lock = assetWlt->lockDecryptedContainer(passlbd);
         signer.setFeed(feed);
         signer.sign();
      }

      EXPECT_TRUE(signer.verify());

      DBTestUtils::ZcVector zcVec;
      zcVec.push_back(signer.serializeSignedTx(), 14000000);

      DBTestUtils::pushNewZc(theBDMt_, zcVec);
      DBTestUtils::waitOnNewZcSignal(clients_, bdvID);
   }

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 30 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 155 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 8  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 0  * COIN);

   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec[0], bdm), 0 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec[1], bdm), 27 * COIN);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(SignerTest, SpendTest_FromExtendedAddress_BIP32)
{
   TestUtils::setBlocks({ "0", "1", "2", "3" }, blk0dat_);

   initBDM();
   clients_->init();
   theBDMt_->start(Config::DBSettings::initMode());
   ASSERT_EQ(theBDMt_->bdm()->waitUntilReady(5s), BDMState::Ready);
   auto bdm = theBDMt_->bdm();
   auto bdvID = DBTestUtils::registerBDV(
      clients_, Config::BitcoinSettings::getMagicBytes());

   std::vector<BinaryData> scrAddrVec {
      TestChain::scrAddrA,
      TestChain::scrAddrB,
      TestChain::scrAddrC,
      TestChain::scrAddrD,
      TestChain::scrAddrE
   };

   //// create assetWlt ////

   auto passphrase = SecureBinaryData::fromString("test");
   Wallets::IO::CreateWalletParams params{
      homedir_,
      Passphrase::SetNew{1ms, 0, passphrase},
      Passphrase::SetNew{1ms, 0, SecureBinaryData::fromString("control")},
      nullptr, 5
   };

   std::unique_ptr<Seeds::ClearTextSeed> seed(
      new Seeds::ClearTextSeed_BIP32(
         Seeds::SeedType::BIP32_Structured));
   auto assetWlt = Wallets::AssetWallet_Single::createFromSeed(move(seed), params);

   //register with db
   DBTestUtils::registerWallet(clients_, bdvID, scrAddrVec, "wallet1",
      false);
   auto bdvPtr = DBTestUtils::getBDV(clients_, bdvID);

   //wait on signals
   DBTestUtils::goOnline(clients_, bdvID);
   DBTestUtils::waitOnBDVReady(clients_, bdvID);
   EXPECT_EQ(TestUtils::getTopBlockHeightInDB(
      theBDMt_->bdm().get(), DB_SELECT::HEADERS), 3U);

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 30 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 55 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 5  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 30 * COIN);

   //grab enough addresses to trigger a lookup extention
   auto accountPtr = assetWlt->getAccountForID(assetWlt->getMainAccountID());
   auto outerAcc = accountPtr->getOuterAccount();
   EXPECT_EQ(outerAcc->getAssetCount(), 5U);

   for (unsigned i = 0; i < 10; i++) {
      assetWlt->getNewAddress();
   }
   auto newAddr = assetWlt->getNewAddress();

   EXPECT_EQ(outerAcc->getAssetCount(), 105U);

   {
      ////spend 27 from wlt to newAddr
      ////send rest back to scrAddrA

      auto spendVal = 27 * COIN;
      Signer signer;

      //instantiate resolver feed overloaded object
      auto feed = std::make_shared<ResolverUtils::TestResolverFeed>();
      feed->addPrivKey(TestChain::privKeyAddrB.getRef());
      feed->addPrivKey(TestChain::privKeyAddrC.getRef());
      feed->addPrivKey(TestChain::privKeyAddrD.getRef());
      feed->addPrivKey(TestChain::privKeyAddrE.getRef());

      //get utxo list for spend value
      auto unspentVec = DBTestUtils::getUTXOsForScrAddrs(bdm, {
         TestChain::scrAddrB,
         TestChain::scrAddrC,
         TestChain::scrAddrD,
         TestChain::scrAddrE
      });

      std::vector<UTXO> utxoVec;
      uint64_t tval = 0;
      auto utxoIter = unspentVec.begin();
      while (utxoIter != unspentVec.end()) {
         tval += utxoIter->getAmount();
         utxoVec.push_back(*utxoIter);

         if (tval > spendVal) {
            break;
         }
         ++utxoIter;
      }

      //create script spender objects
      uint64_t total = 0;
      for (auto& utxo : utxoVec) {
         total += utxo.getAmount();
         signer.addSpender(getSpenderPtr(utxo));
      }

      //spend spendVal to newAddr
      signer.addRecipient(newAddr->getRecipient(spendVal));

      if (total > spendVal) {
         //deal with change, no fee
         auto changeVal = total - spendVal;
         auto recipientChange = std::make_shared<Recipient_P2PKH>(
            TestChain::scrAddrD.getSliceCopy(1, 20), changeVal);
         signer.addRecipient(recipientChange);
      }

      //sign, verify then broadcast
      signer.setFeed(feed);
      signer.sign();
      EXPECT_TRUE(signer.verify());

      DBTestUtils::ZcVector zcVec;
      zcVec.push_back(signer.serializeSignedTx(), 14000000);

      DBTestUtils::pushNewZc(theBDMt_, zcVec);
      DBTestUtils::waitOnNewZcSignal(clients_, bdvID);
   }

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 30 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 55 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 8  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 0  * COIN);

   //register new wallet
   std::vector<BinaryData> hashVec;
   hashVec.push_back(newAddr->getPrefixedHash());
   auto newAddr2 = assetWlt->getNewAddress();
   hashVec.push_back(newAddr2->getPrefixedHash());

   DBTestUtils::registerWallet(clients_, bdvID, hashVec, assetWlt->getID(),
      false);

   //mine some blocks
   DBTestUtils::mineNewBlock(theBDMt_, TestChain::addrC, 2);
   DBTestUtils::waitOnNewBlockSignal(clients_, bdvID);
   EXPECT_EQ(TestUtils::getTopBlockHeightInDB(
      theBDMt_->bdm().get(), DB_SELECT::HEADERS), 5U);

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 30 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 155 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 8  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 0  * COIN);

   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec[0], bdm), 27 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec[1], bdm), 0  * COIN);

   //spend from the new address
   {
      auto spendVal = 27 * COIN;
      Signer signer;

      auto feed = std::make_shared<ResolverFeed_AssetWalletSingle>(assetWlt);

      //get utxo list for spend value
      auto unspentVec = DBTestUtils::getUTXOsForScrAddrs(bdm,
         {hashVec[0], hashVec[1]}
      );

      std::vector<UTXO> utxoVec;
      uint64_t tval = 0;
      auto utxoIter = unspentVec.begin();
      while (utxoIter != unspentVec.end()) {
         tval += utxoIter->getAmount();
         utxoVec.push_back(*utxoIter);

         if (tval > spendVal) {
            break;
         }
         ++utxoIter;
      }

      //create script spender objects
      for (auto& utxo : utxoVec) {
         signer.addSpender(getSpenderPtr(utxo));
      }

      //spend spendVal to newAddr
      signer.addRecipient(newAddr2->getRecipient(spendVal));

      //sign, verify then broadcast
      {
         auto passlbd = [passphrase]
            (const std::set<Wallets::EncryptionKeyId>&)->Passphrase::Result
         {
            return { passphrase, true };
         };

         auto lock = assetWlt->lockDecryptedContainer(passlbd);
         signer.setFeed(feed);
         signer.sign();
      }

      EXPECT_TRUE(signer.verify());

      DBTestUtils::ZcVector zcVec;
      zcVec.push_back(signer.serializeSignedTx(), 14000000);

      DBTestUtils::pushNewZc(theBDMt_, zcVec);
      DBTestUtils::waitOnNewZcSignal(clients_, bdvID);
   }

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 30 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 155 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 8  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 0  * COIN);

   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec[0], bdm), 0  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec[1], bdm), 27 * COIN);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(SignerTest, SpendTest_FromExtendedAddress_Salted)
{
   TestUtils::setBlocks({ "0", "1", "2", "3" }, blk0dat_);

   initBDM();
   clients_->init();
   theBDMt_->start(Config::DBSettings::initMode());
   ASSERT_EQ(theBDMt_->bdm()->waitUntilReady(5s), BDMState::Ready);
   auto bdm = theBDMt_->bdm();
   auto bdvID = DBTestUtils::registerBDV(
      clients_, Config::BitcoinSettings::getMagicBytes());

   std::vector<BinaryData> scrAddrVec {
      TestChain::scrAddrA,
      TestChain::scrAddrB,
      TestChain::scrAddrC,
      TestChain::scrAddrD,
      TestChain::scrAddrE
   };

   //// create assetWlt ////
   auto passphrase = SecureBinaryData::fromString("test");
   Wallets::IO::CreateWalletParams params{
      homedir_,
      Passphrase::SetNew{1ms, 0, passphrase},
      Passphrase::SetNew{1ms, 0, SecureBinaryData::fromString("control")},
      nullptr, 0
   };

   std::unique_ptr<Seeds::ClearTextSeed> seed(
      new Seeds::ClearTextSeed_BIP32(
         Seeds::SeedType::BIP32_Virgin));
   auto assetWlt = Wallets::AssetWallet_Single::createFromSeed(move(seed), params);

   auto rootBip32 = std::dynamic_pointer_cast<
      Assets::AssetEntry_BIP32Root>(assetWlt->getRoot());
   auto seedFingerprint = rootBip32->getSeedFingerprint(true);

   std::vector<unsigned> derPath = {0x80000099, 0x80000001};
   auto salt = Cryptography::PRNG::generateRandomStrong(32);
   auto saltedAccType = Accounts::AccountType_BIP32_Salted::makeFromDerPaths(
      seedFingerprint, {derPath}, salt);
   saltedAccType->setAddressLookup(5);
   saltedAccType->setDefaultAddressType(
      AddressEntryType::P2WPKH);
   saltedAccType->addAddressType(AddressEntryType::P2WPKH);
   saltedAccType->setMain(true);

   Wallets::AddressAccountId accountID;
   {
      auto passphraseLbd = [&passphrase]
         (const std::set<Wallets::EncryptionKeyId>&)->Passphrase::Result
      {
         return { passphrase, true };
      };
      auto lock = assetWlt->lockDecryptedContainer(passphraseLbd);

      //add salted account
      accountID = assetWlt->createBIP32Account(saltedAccType);
   }

   //register with db
   DBTestUtils::registerWallet(clients_, bdvID, scrAddrVec, "wallet1",
      false);
   auto bdvPtr = DBTestUtils::getBDV(clients_, bdvID);

   //wait on signals
   DBTestUtils::goOnline(clients_, bdvID);
   DBTestUtils::waitOnBDVReady(clients_, bdvID);
   EXPECT_EQ(TestUtils::getTopBlockHeightInDB(
      theBDMt_->bdm().get(), DB_SELECT::HEADERS), 3U);

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 30 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 55 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 5  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 30 * COIN);

   //grab enough addresses to trigger a lookup extention
   auto accountPtr = assetWlt->getAccountForID(assetWlt->getMainAccountID());
   auto outerAcc = accountPtr->getOuterAccount();
   EXPECT_EQ(outerAcc->getAssetCount(), 5U);

   for (unsigned i = 0; i < 10; i++) {
      assetWlt->getNewAddress();
   }
   auto newAddr = assetWlt->getNewAddress();
   EXPECT_EQ(outerAcc->getAssetCount(), 105U);

   {
      ////spend 27 from wlt to newAddr
      ////send rest back to scrAddrA

      auto spendVal = 27 * COIN;
      Signer signer;

      //instantiate resolver feed overloaded object
      auto feed = std::make_shared<ResolverUtils::TestResolverFeed>();
      feed->addPrivKey(TestChain::privKeyAddrB.getRef());
      feed->addPrivKey(TestChain::privKeyAddrC.getRef());
      feed->addPrivKey(TestChain::privKeyAddrD.getRef());
      feed->addPrivKey(TestChain::privKeyAddrE.getRef());

      //get utxo list for spend value
      auto unspentVec = DBTestUtils::getUTXOsForScrAddrs(bdm, {
         TestChain::scrAddrB,
         TestChain::scrAddrC,
         TestChain::scrAddrD,
         TestChain::scrAddrE
      });

      std::vector<UTXO> utxoVec;
      uint64_t tval = 0;
      auto utxoIter = unspentVec.begin();
      while (utxoIter != unspentVec.end()) {
         tval += utxoIter->getAmount();
         utxoVec.push_back(*utxoIter);

         if (tval > spendVal) {
            break;
         }
         ++utxoIter;
      }

      //create script spender objects
      uint64_t total = 0;
      for (auto& utxo : utxoVec) {
         total += utxo.getAmount();
         signer.addSpender(getSpenderPtr(utxo));
      }

      //spend spendVal to newAddr
      signer.addRecipient(newAddr->getRecipient(spendVal));

      if (total > spendVal) {
         //deal with change, no fee
         auto changeVal = total - spendVal;
         auto recipientChange = std::make_shared<Recipient_P2PKH>(
            TestChain::scrAddrD.getSliceCopy(1, 20), changeVal);
         signer.addRecipient(recipientChange);
      }

      //sign, verify then broadcast
      signer.setFeed(feed);
      signer.sign();
      EXPECT_TRUE(signer.verify());

      DBTestUtils::ZcVector zcVec;
      zcVec.push_back(signer.serializeSignedTx(), 14000000);

      DBTestUtils::pushNewZc(theBDMt_, zcVec);
      DBTestUtils::waitOnNewZcSignal(clients_, bdvID);
   }

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 30 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 55 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 8  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 0  * COIN);

   //register new wallet
   std::vector<BinaryData> hashVec;
   hashVec.push_back(newAddr->getPrefixedHash());
   auto newAddr2 = assetWlt->getNewAddress();
   hashVec.push_back(newAddr2->getPrefixedHash());

   DBTestUtils::registerWallet(clients_, bdvID, hashVec, assetWlt->getID(),
      false);

   //mine some blocks
   DBTestUtils::mineNewBlock(theBDMt_, TestChain::addrC, 2);
   DBTestUtils::waitOnNewBlockSignal(clients_, bdvID);
   EXPECT_EQ(TestUtils::getTopBlockHeightInDB(
      theBDMt_->bdm().get(), DB_SELECT::HEADERS), 5U);

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 30 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 155 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 8  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 0  * COIN);

   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec[0], bdm), 27 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec[1], bdm), 0  * COIN);

   //spend from the new address
   {
      auto spendVal = 27 * COIN;
      Signer signer;

      auto feed = std::make_shared<ResolverFeed_AssetWalletSingle>(assetWlt);

      //get utxo list for spend value
      auto unspentVec = DBTestUtils::getUTXOsForScrAddrs(bdm,
         {hashVec[0], hashVec[1]}
      );

      std::vector<UTXO> utxoVec;
      uint64_t tval = 0;
      auto utxoIter = unspentVec.begin();
      while (utxoIter != unspentVec.end()) {
         tval += utxoIter->getAmount();
         utxoVec.push_back(*utxoIter);

         if (tval > spendVal) {
            break;
         }
         ++utxoIter;
      }

      //create script spender objects
      for (auto& utxo : utxoVec) {
         signer.addSpender(getSpenderPtr(utxo));
      }

      //spend spendVal to newAddr
      signer.addRecipient(newAddr2->getRecipient(spendVal));

      //sign, verify then broadcast
      {
         auto passlbd = [passphrase]
            (const std::set<Wallets::EncryptionKeyId>&)
            ->Passphrase::Result
         {
            return { passphrase, true };
         };

         auto lock = assetWlt->lockDecryptedContainer(passlbd);
         signer.setFeed(feed);
         signer.sign();
      }

      EXPECT_TRUE(signer.verify());

      DBTestUtils::ZcVector zcVec;
      zcVec.push_back(signer.serializeSignedTx(), 14000000);

      DBTestUtils::pushNewZc(theBDMt_, zcVec);
      DBTestUtils::waitOnNewZcSignal(clients_, bdvID);
   }

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 30 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 155 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 8  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 0  * COIN);

   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec[0], bdm), 0  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec[1], bdm), 27 * COIN);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(SignerTest, SpendTest_FromExtendedAddress_ECDH)
{
   //ecdh account base key pair
   auto privKey = READHEX(
      "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F");
   auto pubKey = Cryptography::ECDSA::computePublicKey(privKey, true);

   //setup bdm
   TestUtils::setBlocks({ "0", "1", "2", "3" }, blk0dat_);
   initBDM();

   clients_->init();
   theBDMt_->start(Config::DBSettings::initMode());
   ASSERT_EQ(theBDMt_->bdm()->waitUntilReady(5s), BDMState::Ready);
   auto bdm = theBDMt_->bdm();
   auto bdvID = DBTestUtils::registerBDV(
      clients_, Config::BitcoinSettings::getMagicBytes());

   std::vector<BinaryData> scrAddrVec {
      TestChain::scrAddrA,
      TestChain::scrAddrB,
      TestChain::scrAddrC,
      TestChain::scrAddrD,
      TestChain::scrAddrE
   };

   //// create assetWlt ////
   auto passphrase = SecureBinaryData::fromString("test");
   Wallets::IO::CreateWalletParams params{
      homedir_,
      Passphrase::SetNew{1ms, 0, passphrase},
      Passphrase::SetNew{1ms, 0, SecureBinaryData::fromString("control")},
      nullptr, 0
   };

   std::unique_ptr<Seeds::ClearTextSeed> seed(
      new Seeds::ClearTextSeed_BIP32(
         Seeds::SeedType::BIP32_Virgin));
   auto assetWlt = Wallets::AssetWallet_Single::createFromSeed(move(seed), params);

   auto ecdhAccType = std::make_shared<Accounts::AccountType_ECDH>(
      privKey.getRef(), pubKey);
   ecdhAccType->setDefaultAddressType(
      AddressEntryType::P2WPKH);
   ecdhAccType->addAddressType(AddressEntryType::P2WPKH);
   ecdhAccType->setMain(true);

   //add salted account
   std::shared_ptr<Accounts::AddressAccount> addrAccountObj;
   {
      auto passphraseLbd = [&passphrase]
         (const std::set<Wallets::EncryptionKeyId>&)->Passphrase::Result
      {
         return { passphrase, true };
      };
      auto lock = assetWlt->lockDecryptedContainer(passphraseLbd);
      addrAccountObj = assetWlt->createAccount(ecdhAccType, nullptr);
   }

   //register with db
   DBTestUtils::registerWallet(clients_, bdvID, scrAddrVec, "wallet1",
      false);
   auto bdvPtr = DBTestUtils::getBDV(clients_, bdvID);

   //wait on signals
   DBTestUtils::goOnline(clients_, bdvID);
   DBTestUtils::waitOnBDVReady(clients_, bdvID);
   EXPECT_EQ(TestUtils::getTopBlockHeightInDB(
      theBDMt_->bdm().get(), DB_SELECT::HEADERS), 3U);

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 30 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 55 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 5  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 30 * COIN);

   //generate some ECDH addresses
   EXPECT_EQ(TestUtils::getMainAccountAssetCount(assetWlt), 0U);

   auto assAccPtr = addrAccountObj->getOuterAccount();
   auto accPtr = dynamic_cast<Accounts::AssetAccount_ECDH*>(assAccPtr.get());
   ASSERT_NE(accPtr, nullptr);

   for (unsigned i = 0; i < 5; i++) {
      auto tx = assetWlt->beginSubDBTransaction(assetWlt->getID(), true);
      auto salt = Cryptography::PRNG::generateRandomStrong(32);
      accPtr->addSalt(tx, salt);
   }

   std::vector<std::shared_ptr<AddressEntry>> addrVec;
   for (unsigned i = 0; i < 5; i++) {
      addrVec.push_back(assetWlt->getNewAddress());
   }
   EXPECT_EQ(TestUtils::getMainAccountAssetCount(assetWlt), 5U);

   {
      ////spend 27 from wlt to newAddr
      ////send rest back to scrAddrA

      auto spendVal = 27 * COIN;
      Signer signer;

      //instantiate resolver feed overloaded object
      auto feed = std::make_shared<ResolverUtils::TestResolverFeed>();
      feed->addPrivKey(TestChain::privKeyAddrB.getRef());
      feed->addPrivKey(TestChain::privKeyAddrC.getRef());
      feed->addPrivKey(TestChain::privKeyAddrD.getRef());
      feed->addPrivKey(TestChain::privKeyAddrE.getRef());

      //get utxo list for spend value
      auto unspentVec = DBTestUtils::getUTXOsForScrAddrs(bdm, {
         TestChain::scrAddrB,
         TestChain::scrAddrC,
         TestChain::scrAddrD,
         TestChain::scrAddrE
      });

      std::vector<UTXO> utxoVec;
      uint64_t tval = 0;
      auto utxoIter = unspentVec.begin();
      while (utxoIter != unspentVec.end()) {
         tval += utxoIter->getAmount();
         utxoVec.push_back(*utxoIter);

         if (tval > spendVal) {
            break;
         }
         ++utxoIter;
      }

      //create script spender objects
      uint64_t total = 0;
      for (auto& utxo : utxoVec) {
         total += utxo.getAmount();
         signer.addSpender(getSpenderPtr(utxo));
      }

      //spend spendVal to newAddr
      signer.addRecipient(addrVec[0]->getRecipient(spendVal));

      if (total > spendVal) {
         //deal with change, no fee
         auto changeVal = total - spendVal;
         auto recipientChange = std::make_shared<Recipient_P2PKH>(
            TestChain::scrAddrD.getSliceCopy(1, 20), changeVal);
         signer.addRecipient(recipientChange);
      }

      //sign, verify then broadcast
      signer.setFeed(feed);
      signer.sign();
      EXPECT_TRUE(signer.verify());

      DBTestUtils::ZcVector zcVec;
      zcVec.push_back(signer.serializeSignedTx(), 14000000);

      DBTestUtils::pushNewZc(theBDMt_, zcVec);
      DBTestUtils::waitOnNewZcSignal(clients_, bdvID);
   }

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 30 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 55 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 8  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 0  * COIN);

   //register new wallet
   std::vector<BinaryData> hashVec;
   hashVec.push_back(addrVec[0]->getPrefixedHash());
   hashVec.push_back(addrVec[1]->getPrefixedHash());

   DBTestUtils::registerWallet(clients_, bdvID, hashVec, assetWlt->getID(),
      false);

   //mine some blocks
   DBTestUtils::mineNewBlock(theBDMt_, TestChain::addrC, 2);
   DBTestUtils::waitOnNewBlockSignal(clients_, bdvID);
   EXPECT_EQ(TestUtils::getTopBlockHeightInDB(
      theBDMt_->bdm().get(), DB_SELECT::HEADERS), 5U);

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 30 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 155 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 8  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 0  * COIN);

   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec[0], bdm), 27 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec[1], bdm), 0  * COIN);

   //spend from the new address
   {
      //spend from the new address

      auto spendVal = 27 * COIN;
      Signer signer;

      auto feed = std::make_shared<ResolverFeed_AssetWalletSingle>(assetWlt);

      //get utxo list for spend value
      auto unspentVec = DBTestUtils::getUTXOsForScrAddrs(bdm,
         {hashVec[0], hashVec[1]}
      );

      std::vector<UTXO> utxoVec;
      uint64_t tval = 0;
      auto utxoIter = unspentVec.begin();
      while (utxoIter != unspentVec.end()) {
         tval += utxoIter->getAmount();
         utxoVec.push_back(*utxoIter);

         if (tval > spendVal) {
            break;
         }
         ++utxoIter;
      }

      //create script spender objects
      for (auto& utxo : utxoVec) {
         signer.addSpender(getSpenderPtr(utxo));
      }

      //spend spendVal to newAddr
      signer.addRecipient(addrVec[1]->getRecipient(spendVal));

      //sign, verify then broadcast
      {
         auto passlbd = [passphrase]
            (const std::set<Wallets::EncryptionKeyId>&)->Passphrase::Result
         {
            return { passphrase, true };
         };

         auto lock = assetWlt->lockDecryptedContainer(passlbd);
         signer.setFeed(feed);
         signer.sign();
      }

      EXPECT_TRUE(signer.verify());

      DBTestUtils::ZcVector zcVec;
      zcVec.push_back(signer.serializeSignedTx(), 14000000);

      DBTestUtils::pushNewZc(theBDMt_, zcVec);
      DBTestUtils::waitOnNewZcSignal(clients_, bdvID);
   }

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 30 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 155 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 8  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 0  * COIN);

   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec[0], bdm), 0  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(hashVec[1], bdm), 27 * COIN);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(SignerTest, SpendTest_InjectSignature)
{
   TestUtils::setBlocks({ "0", "1", "2", "3" }, blk0dat_);

   initBDM();
   clients_->init();
   theBDMt_->start(Config::DBSettings::initMode());
   ASSERT_EQ(theBDMt_->bdm()->waitUntilReady(5s), BDMState::Ready);
   auto bdm = theBDMt_->bdm();
   auto bdvID = DBTestUtils::registerBDV(
      clients_, Config::BitcoinSettings::getMagicBytes());

   std::vector<BinaryData> scrAddrVec {
      TestChain::scrAddrA,
      TestChain::scrAddrB,
      TestChain::scrAddrC,
      TestChain::scrAddrD,
      TestChain::scrAddrE
   };

   Wallets::IO::CreateWalletParams params{
      homedir_,
      Passphrase::SetNew{1ms, 0, {}},
      Passphrase::SetNew{1ms, 0, {}},
      nullptr, 5
   };

   //// create assetWlt ////
   std::unique_ptr<Seeds::ClearTextSeed> seed(
      new Seeds::ClearTextSeed_BIP32(
         Seeds::SeedType::BIP32_Structured));
   auto assetWlt = Wallets::AssetWallet_Single::createFromSeed(
      std::move(seed), params);

   //register with db
   std::vector<std::shared_ptr<AddressEntry>> addrVec;
   addrVec.push_back(assetWlt->getNewAddress(AddressEntryType::P2WPKH));
   addrVec.push_back(assetWlt->getNewAddress(AddressEntryType::P2WPKH));
   addrVec.push_back(assetWlt->getNewAddress(AddressEntryType::P2WPKH));

   std::vector<BinaryData> hashVec;
   for (auto addrPtr : addrVec) {
      hashVec.push_back(addrPtr->getPrefixedHash());
   }
   DBTestUtils::registerWallet(clients_, bdvID, hashVec, assetWlt->getID(),
      false);
   DBTestUtils::registerWallet(clients_, bdvID, scrAddrVec, "wallet1",
      false);
   auto bdvPtr = DBTestUtils::getBDV(clients_, bdvID);

   //wait on signals
   DBTestUtils::goOnline(clients_, bdvID);
   DBTestUtils::waitOnBDVReady(clients_, bdvID);

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 30 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 55 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 5  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 30 * COIN);

   //check new wallet balances
   for (auto& addrPtr : addrVec) {
      EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrPtr->getPrefixedHash(), bdm), 0 * COIN);
   }

   {
      ////spend 27 from wlt to assetWlt's first 2 unused addresses
      ////send rest back to scrAddrA

      auto spendVal = 27 * COIN;
      Signer signer;
      Signer signer_inject;

      //instantiate resolver feed overloaded object
      auto feed = std::make_shared<ResolverUtils::TestResolverFeed>();
      feed->addPrivKey(TestChain::privKeyAddrB.getRef());
      feed->addPrivKey(TestChain::privKeyAddrC.getRef());
      feed->addPrivKey(TestChain::privKeyAddrD.getRef());
      feed->addPrivKey(TestChain::privKeyAddrE.getRef());

      //get utxo list for spend value
      auto unspentVec = DBTestUtils::getUTXOsForScrAddrs(bdm, {
         TestChain::scrAddrB,
         TestChain::scrAddrC,
         TestChain::scrAddrD,
         TestChain::scrAddrE
      });

      std::vector<UTXO> utxoVec;
      uint64_t tval = 0;
      auto utxoIter = unspentVec.begin();
      while (utxoIter != unspentVec.end()) {
         tval += utxoIter->getAmount();
         utxoVec.push_back(*utxoIter);

         if (tval > spendVal) {
            break;
         }
         ++utxoIter;
      }

      //create script spender objects
      uint64_t total = 0;
      unsigned sigCount = 0;
      for (auto& utxo : utxoVec) {
         total += utxo.getAmount();
         signer.addSpender(getSpenderPtr(utxo));
         signer_inject.addSpender(getSpenderPtr(utxo));
         ++sigCount;
      }

      //spend 12 to addr0, use P2WPKH
      signer.addRecipient(addrVec[0]->getRecipient(12 * COIN));
      signer_inject.addRecipient(addrVec[0]->getRecipient(12 * COIN));

      //spend 15 to addr1, use P2WPKH
      signer.addRecipient(addrVec[1]->getRecipient(15 * COIN));
      signer_inject.addRecipient(addrVec[1]->getRecipient(15 * COIN));

      if (total > spendVal) {
         //deal with change, no fee
         auto changeVal = total - spendVal;
         auto recipientChange = std::make_shared<Recipient_P2PKH>(
            TestChain::scrAddrD.getSliceCopy(1, 20), changeVal);
         signer.addRecipient(recipientChange);
         signer_inject.addRecipient(recipientChange);
      }


      //sign & verify
      signer.setFeed(feed);
      signer.sign();
      EXPECT_TRUE(signer.verify());

      //extract sigs from tx 
      auto signedTxRaw = signer.serializeSignedTx();
      std::vector<SecureBinaryData> sigs;
      {
         Tx signedTx(signedTxRaw);

         for (unsigned i=0; i<signedTx.getNumTxIn(); i++) {
            auto txInCopy = signedTx.getTxInCopy(i);
            auto script = txInCopy.getScript();

            auto scriptItems = BtcUtils::splitPushOnlyScriptRefs(script);
            for (auto& item : scriptItems) {
               if (item.getSize() > 68 &&
                  item.getPtr()[0] == 0x30 &&
                  item.getPtr()[2] == 0x02) {
                  sigs.push_back(item);
                  break;
               }
            }
         }

         ASSERT_EQ(sigs.size(), sigCount);
      }

      //try to inject into unresolved signer, should fail
      for (unsigned i=0; i<sigs.size(); i++) {
         try {
            signer_inject.injectSignature(i, sigs[i]);
            EXPECT_TRUE(false);
         } catch (const std::exception&) {}
      }

      //resolve signer
      signer_inject.setFeed(feed);
      signer_inject.resolvePublicData();
      EXPECT_FALSE(signer_inject.verify());
      EXPECT_FALSE(signer_inject.isSigned());

      //inject sigs
      for (unsigned i=0; i<sigs.size(); i++) {
         try {
            signer_inject.injectSignature(i, sigs[i]);
         } catch (const std::exception&) {
            EXPECT_TRUE(false);
         }
      }

      //verify sigs
      EXPECT_TRUE(signer_inject.isSigned());
      EXPECT_TRUE(signer_inject.verify());
      
      //finally, broadcast
      DBTestUtils::ZcVector zcVec;
      zcVec.push_back(signedTxRaw, 14000000);

      DBTestUtils::pushNewZc(theBDMt_, zcVec);
      DBTestUtils::waitOnNewZcSignal(clients_, bdvID);
   }

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 30 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 55 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 8  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 0  * COIN);

   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[0]->getPrefixedHash(), bdm), 12 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[1]->getPrefixedHash(), bdm), 15 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[2]->getPrefixedHash(), bdm), 0  * COIN);

   {
      ////spend 18 back to scrAddrB, with change to addr2

      auto spendVal = 18 * COIN;
      Signer signer2;
      Signer signer_inject;
      signer2.setFlags(SCRIPT_VERIFY_SEGWIT);

      //get utxo list for spend value
      auto unspentVec = DBTestUtils::getZCUTXOs(bdm, {
         addrVec[0]->getPrefixedHash(),
         addrVec[1]->getPrefixedHash(),
         addrVec[2]->getPrefixedHash()
      });

      //create feed from asset wallet
      auto assetFeed = std::make_shared<ResolverFeed_AssetWalletSingle>(assetWlt);

      //create spenders
      uint64_t total = 0;
      for (auto& utxo : unspentVec) {
         total += utxo.getAmount();
         signer2.addSpender(getSpenderPtr(utxo));
         signer_inject.addSpender(getSpenderPtr(utxo));
      }

      //creates outputs
      //spend 18 to scrAddrB, use P2PKH
      auto recipient2 = std::make_shared<Recipient_P2PKH>(
         TestChain::scrAddrB.getSliceCopy(1, 20), spendVal);
      signer2.addRecipient(recipient2);
      signer_inject.addRecipient(recipient2);

      if (total > spendVal) {
         //change to addr2, use P2WPKH
         auto changeVal = total - spendVal;
         auto addr2 = assetWlt->getNewAddress(AddressEntryType::P2WPKH);
         signer2.addRecipient(addrVec[2]->getRecipient(changeVal));
         signer_inject.addRecipient(addrVec[2]->getRecipient(changeVal));
      }

      //grab the unsigned tx and get the tx hash from it
      BinaryData txHashUnsigned;
      {
         auto unsignedTxRaw = signer2.serializeUnsignedTx();
         Tx unsignedTx(unsignedTxRaw);
         txHashUnsigned = unsignedTx.getThisHash();
      }

      auto hashFromSigner = signer2.getTxId();
      EXPECT_EQ(txHashUnsigned, hashFromSigner);

      //sign & verify
      {
         auto lock = assetWlt->lockDecryptedContainer({});
         signer2.setFeed(assetFeed);
         signer2.sign();
      }
      EXPECT_TRUE(signer2.verify());

      DBTestUtils::ZcVector zcVec2;
      auto signedTxRaw = signer2.serializeSignedTx();

      //extract sigs from tx 
      std::vector<SecureBinaryData> sigs;
      {
         Tx signedTx(signedTxRaw);
         for (unsigned i=0; i<signedTx.getNumTxIn(); i++) {
            auto witnessStart = signedTx.getWitnessOffset(i);
            auto witnessEnd = signedTx.getWitnessOffset(i+1);

            BinaryDataRef witnessDataRef(
               signedTxRaw.getPtr() + witnessStart,
               witnessEnd - witnessStart);
            BinaryRefReader brrWit(witnessDataRef);

            auto count = brrWit.get_var_int();
            for (unsigned y=0; y<count; y++) {
               auto len = brrWit.get_var_int();
               auto data = brrWit.get_BinaryDataRef(len);

               if (data.getSize() > 68 &&
                  data.getPtr()[0] == 0x30 &&
                  data.getPtr()[2] == 0x02) {
                  sigs.push_back(data);
               }
            }
         }
      }
      ASSERT_EQ(sigs.size(), 2ULL);

      //try to inject into unresolved signer, should fail
      for (unsigned i=0; i<sigs.size(); i++) {
         try {
            signer_inject.injectSignature(i, sigs[i]);
            EXPECT_TRUE(false);
         } catch (const std::exception&) {}
      }

      //resolve signer
      signer_inject.setFeed(assetFeed);
      signer_inject.resolvePublicData();
      EXPECT_FALSE(signer_inject.verify());
      EXPECT_FALSE(signer_inject.isSigned());

      //inject sigs
      for (unsigned i=0; i<sigs.size(); i++) {
         try {
            signer_inject.injectSignature(i, sigs[i]);
         } catch (const std::exception&) {
            EXPECT_TRUE(false);
         }
      }

      //verify sigs
      EXPECT_TRUE(signer_inject.isSigned());
      EXPECT_TRUE(signer_inject.verify());

      //finally, broadcast
      zcVec2.push_back(signedTxRaw, 15000000);

      Tx signedTx(signedTxRaw);
      EXPECT_EQ(signedTx.getThisHash(), txHashUnsigned);

      DBTestUtils::pushNewZc(theBDMt_, zcVec2);
      DBTestUtils::waitOnNewZcSignal(clients_, bdvID);
   }

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 48 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 55 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 8  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 0  * COIN);

   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[0]->getPrefixedHash(), bdm), 0 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[1]->getPrefixedHash(), bdm), 0 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[2]->getPrefixedHash(), bdm), 9 * COIN);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(SignerTest, SpendTest_InjectSignature_Multisig)
{
   TestUtils::setBlocks({ "0", "1", "2", "3" }, blk0dat_);

   initBDM();
   clients_->init();
   theBDMt_->start(Config::DBSettings::initMode());
   ASSERT_EQ(theBDMt_->bdm()->waitUntilReady(5s), BDMState::Ready);
   auto bdm = theBDMt_->bdm();
   auto bdvID = DBTestUtils::registerBDV(
      clients_, Config::BitcoinSettings::getMagicBytes());

   std::vector<BinaryData> scrAddrVec {
      TestChain::scrAddrA,
      TestChain::scrAddrB,
      TestChain::scrAddrC,
      TestChain::scrAddrD,
      TestChain::scrAddrE
   };

   //// create 3 assetWlt ////
   Wallets::IO::CreateWalletParams params{
      homedir_,
      Passphrase::SetNew{1ms, 0, {}},
      Passphrase::SetNew{1ms, 0, {}},
      nullptr, 3
   };

   std::unique_ptr<Seeds::ClearTextSeed> seed1(
      new Seeds::ClearTextSeed_Armory());
   auto assetWlt_1 = Wallets::AssetWallet_Single::createFromSeed(
      move(seed1), params);

   std::unique_ptr<Seeds::ClearTextSeed> seed2(
      new Seeds::ClearTextSeed_Armory());
   auto assetWlt_2 = Wallets::AssetWallet_Single::createFromSeed(
      move(seed2), params);

   std::unique_ptr<Seeds::ClearTextSeed> seed3(
      new Seeds::ClearTextSeed_Armory());
   auto assetWlt_3 = Wallets::AssetWallet_Single::createFromSeed(
      move(seed3), params);

   //create 2-of-3 multisig asset entry from 3 different wallets
   std::map<BinaryData, std::shared_ptr<Assets::AssetEntry>> asset_single_map;
   auto asset1 = TestUtils::getMainAccountAssetForIndex(assetWlt_1, 0);
   auto wltid1_bd = assetWlt_1->getID();
   asset_single_map.insert(make_pair(BinaryData::fromString(wltid1_bd), asset1));

   auto asset2 = TestUtils::getMainAccountAssetForIndex(assetWlt_2, 0);
   auto wltid2_bd = assetWlt_2->getID();
   asset_single_map.insert(make_pair(BinaryData::fromString(wltid2_bd), asset2));

   auto asset4_singlesig = assetWlt_2->getNewAddress();

   auto asset3 = TestUtils::getMainAccountAssetForIndex(assetWlt_3, 0);
   auto wltid3_bd = assetWlt_3->getID();
   asset_single_map.insert(make_pair(BinaryData::fromString(wltid3_bd), asset3));

   auto ae_ms = std::make_shared<Assets::AssetEntry_Multisig>(
      Wallets::AssetId::getRootAssetId(),
      asset_single_map, 2, 3);
   auto addr_ms_raw = std::make_shared<AddressEntry_Multisig>(ae_ms, true);
   auto addr_p2wsh = std::make_shared<AddressEntry_P2WSH>(addr_ms_raw);

   //register with db
   std::vector<BinaryData> addrVec;
   addrVec.push_back(addr_p2wsh->getPrefixedHash());

   std::vector<BinaryData> addrVec_singleSig;
   auto addrSet = assetWlt_2->getAddrHashSet();
   for (auto& addr : addrSet) {
      addrVec_singleSig.push_back(addr);
   }
   DBTestUtils::registerWallet(clients_, bdvID, addrVec, "ms_entry",
      false);
   DBTestUtils::registerWallet(clients_, bdvID, scrAddrVec, "wallet1",
      false);
   DBTestUtils::registerWallet(clients_, bdvID, addrVec_singleSig, assetWlt_2->getID(),
      false);
   auto bdvPtr = DBTestUtils::getBDV(clients_, bdvID);

   //wait on signals
   DBTestUtils::goOnline(clients_, bdvID);
   DBTestUtils::waitOnBDVReady(clients_, bdvID);

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 30 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 55 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 5  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 30 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[0], bdm), 0 * COIN);

   {
      ////spend 27 from wlt to ms_wlt only address
      ////send rest back to scrAddrA

      auto spendVal = 27 * COIN;
      Signer signer;

      //instantiate resolver feed overloaded object
      auto feed = std::make_shared<ResolverUtils::TestResolverFeed>();
      feed->addPrivKey(TestChain::privKeyAddrB.getRef());
      feed->addPrivKey(TestChain::privKeyAddrC.getRef());
      feed->addPrivKey(TestChain::privKeyAddrD.getRef());
      feed->addPrivKey(TestChain::privKeyAddrE.getRef());

      //get utxo list for spend value
      auto unspentVec = DBTestUtils::getUTXOsForScrAddrs(bdm, {
         TestChain::scrAddrB,
         TestChain::scrAddrC,
         TestChain::scrAddrD,
         TestChain::scrAddrE
      });

      std::vector<UTXO> utxoVec;
      uint64_t tval = 0;
      auto utxoIter = unspentVec.begin();
      while (utxoIter != unspentVec.end()) {
         tval += utxoIter->getAmount();
         utxoVec.push_back(*utxoIter);

         if (tval > spendVal) {
            break;
         }
         ++utxoIter;
      }

      //create script spender objects
      uint64_t total = 0;
      for (auto& utxo : utxoVec) {
         total += utxo.getAmount();
         signer.addSpender(getSpenderPtr(utxo));
      }

      //spend 20 to nested p2wsh script hash
      signer.addRecipient(addr_p2wsh->getRecipient(20 * COIN));

      //spend 7 to assetWlt_2
      signer.addRecipient(asset4_singlesig->getRecipient(7 * COIN));

      if (total > spendVal) {
         //change to scrAddrD, no fee
         auto changeVal = total - spendVal;
         auto recipientChange = std::make_shared<Recipient_P2PKH>(
            TestChain::scrAddrD.getSliceCopy(1, 20), changeVal);
         signer.addRecipient(recipientChange);
      }

      //sign, verify then broadcast
      signer.setFeed(feed);
      signer.sign();
      EXPECT_TRUE(signer.verify());
      auto zcHash = signer.getTxId();

      DBTestUtils::ZcVector zcVec;
      zcVec.push_back(signer.serializeSignedTx(), 14000000);

      DBTestUtils::pushNewZc(theBDMt_, zcVec);
      DBTestUtils::waitOnNewZcSignal(clients_, bdvID);

      //grab ZC from DB and verify it again
      auto zc_from_db = DBTestUtils::getTxByHash(clients_, bdvID, zcHash);
      auto raw_tx = zc_from_db.serialize();
      auto bctx = BCTX::parse(raw_tx);
      TransactionVerifier tx_verifier(*bctx, utxoVec);
      ASSERT_TRUE(tx_verifier.evaluateState().isValid());
   }

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 30 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 55 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 8  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 0  * COIN);

   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[0], bdm), 20 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(asset4_singlesig->getPrefixedHash(), bdm), 7 * COIN);

   auto spendVal = 18 * COIN;
   Signer signer2;
   signer2.setFlags(SCRIPT_VERIFY_SEGWIT);

   //get the zc utxo (ms script)
   auto unspentVec = DBTestUtils::getZCUTXOs(bdm, {addrVec[0]});
   ASSERT_EQ(unspentVec.size(), 1ULL);

   auto unspentVec_singleSig = DBTestUtils::getZCUTXOs(bdm, {asset4_singlesig->getPrefixedHash()});
   ASSERT_EQ(unspentVec_singleSig.size(), 1ULL);

   unspentVec.insert(unspentVec.end(),
      unspentVec_singleSig.begin(), unspentVec_singleSig.end());

   //create feed from asset wallet 1
   auto feed_ms = std::make_shared<ResolverFeed_AssetWalletSingle_ForMultisig>(assetWlt_1);
   auto assetFeed = std::make_shared<ResolverUtils::CustomFeed>(addr_p2wsh, feed_ms);

   //create spenders
   uint64_t total = 0;
   for (auto& utxo : unspentVec) {
      total += utxo.getAmount();
      signer2.addSpender(getSpenderPtr(utxo));
   }

   //creates outputs
   //spend 18 to addr 0, use P2PKH
   auto recipient2 = std::make_shared<Recipient_P2PKH>(
      TestChain::scrAddrB.getSliceCopy(1, 20), spendVal);
   signer2.addRecipient(recipient2);

   if (total > spendVal) {
      //deal with change, no fee
      auto changeVal = total - spendVal;
      signer2.addRecipient(addr_p2wsh->getRecipient(changeVal));
   }

   //sign, verify & return signed tx
   Signer signer_inject;
   signer_inject.deserializeState(signer2.serializeState());
   signer2.setFeed(assetFeed);
   signer2.resolvePublicData();
   auto signerState = signer2.evaluateSignedState();

   {
      EXPECT_EQ(signerState.getEvalMapSize(), 2ULL);

      const auto& txinEval = signerState.getSignedStateForInput(0);
      const auto& pubkeyMap = txinEval.getPubKeyMap();
      EXPECT_EQ(pubkeyMap.size(), 3ULL);
      for (auto& pubkeyState : pubkeyMap)
         EXPECT_FALSE(pubkeyState.second);

      const auto& txinEval2 = signerState.getSignedStateForInput(1);
      const auto& pubkeyMap_2 = txinEval2.getPubKeyMap();
      EXPECT_EQ(pubkeyMap_2.size(), 0ULL);
   }

   {
      auto lock = assetWlt_1->lockDecryptedContainer({});
      signer2.sign();
   }

   EXPECT_FALSE(signer2.verify());

   {
      //signer state with 1 sig
      EXPECT_FALSE(signer2.isSigned());
      signerState = signer2.evaluateSignedState();

      EXPECT_EQ(signerState.getEvalMapSize(), 2U);

      const auto& txinEval = signerState.getSignedStateForInput(0);
      EXPECT_EQ(txinEval.getSigCount(), 1U);

      auto asset_single = std::dynamic_pointer_cast<Assets::AssetEntry_Single>(asset1);
      ASSERT_NE(asset_single, nullptr);
      ASSERT_TRUE(txinEval.isSignedForPubKey(asset_single->getPubKey()->getCompressedKey()));
   }

   Signer signer3;
   //create feed from asset wallet 2
   auto feed_ms3 = std::make_shared<ResolverFeed_AssetWalletSingle_ForMultisig>(assetWlt_2);
   auto assetFeed3 = std::make_shared<ResolverUtils::CustomFeed>(addr_p2wsh, feed_ms3);
   signer3.deserializeState(signer2.serializeState());

   {
      //make sure sig was properly carried over with state
      EXPECT_FALSE(signer3.isSigned());
      signerState = signer3.evaluateSignedState();

      EXPECT_EQ(signerState.getEvalMapSize(), 2U);
      auto txinEval = signerState.getSignedStateForInput(0);
      EXPECT_EQ(txinEval.getSigCount(), 1U);

      auto asset_single = std::dynamic_pointer_cast<Assets::AssetEntry_Single>(asset1);
      ASSERT_NE(asset_single, nullptr);
      ASSERT_TRUE(txinEval.isSignedForPubKey(asset_single->getPubKey()->getCompressedKey()));
   }

   signer3.setFeed(assetFeed3);

   {
      auto lock = assetWlt_2->lockDecryptedContainer({});
      signer3.sign();

      signerState = signer3.evaluateSignedState();
      EXPECT_EQ(signerState.getEvalMapSize(), 2U);
      auto&& txinEval = signerState.getSignedStateForInput(0);
      EXPECT_EQ(txinEval.getSigCount(), 2U);

      auto asset_single = std::dynamic_pointer_cast<Assets::AssetEntry_Single>(asset2);
      ASSERT_NE(asset_single, nullptr);
      ASSERT_TRUE(txinEval.isSignedForPubKey(asset_single->getPubKey()->getCompressedKey()));
   }

   {
      auto assetFeed4 = std::make_shared<ResolverFeed_AssetWalletSingle>(assetWlt_2);
      signer3.resetFeed();
      signer3.setFeed(assetFeed4);
      auto lock = assetWlt_2->lockDecryptedContainer({});
      signer3.sign();
   }

   ASSERT_TRUE(signer3.isSigned());
   EXPECT_TRUE(signer3.verify());

   {
      //should have 2 sigs now
      EXPECT_TRUE(signer3.isSigned());
      signerState = signer3.evaluateSignedState();

      EXPECT_EQ(signerState.getEvalMapSize(), 2U);
      auto txinEval = signerState.getSignedStateForInput(0);
      EXPECT_EQ(txinEval.getSigCount(), 2U);

      auto asset_single = std::dynamic_pointer_cast<Assets::AssetEntry_Single>(asset1);
      ASSERT_NE(asset_single, nullptr);
      ASSERT_TRUE(txinEval.isSignedForPubKey(asset_single->getPubKey()->getCompressedKey()));

      asset_single = std::dynamic_pointer_cast<Assets::AssetEntry_Single>(asset2);
      ASSERT_NE(asset_single, nullptr);
      ASSERT_TRUE(txinEval.isSignedForPubKey(asset_single->getPubKey()->getCompressedKey()));
   }

   //extract sigs from tx
   auto tx1 = signer3.serializeSignedTx();
   std::vector<SecureBinaryData> sigs;
   {
      Tx signedTx(tx1);
      for (unsigned i=0; i<signedTx.getNumTxIn(); i++) {
         auto witnessStart = signedTx.getWitnessOffset(i);
         auto witnessEnd = signedTx.getWitnessOffset(i+1);

         BinaryDataRef witnessDataRef(
            tx1.getPtr() + witnessStart,
            witnessEnd - witnessStart);
         BinaryRefReader brrWit(witnessDataRef);

         auto count = brrWit.get_var_int();
         for (unsigned y=0; y<count; y++) {
            auto len = brrWit.get_var_int();
            auto data = brrWit.get_BinaryDataRef(len);

            if (data.getSize() > 68 &&
               data.getPtr()[0] == 0x30 &&
               data.getPtr()[2] == 0x02) {
               sigs.push_back(data);
            }
         }
      }

      for (unsigned i=0; i<signedTx.getNumTxIn(); i++) {
         auto txInCopy = signedTx.getTxInCopy(i);
         auto script = txInCopy.getScript();
         auto scriptItems = BtcUtils::splitPushOnlyScriptRefs(script);
         for (auto& item : scriptItems) {
            if (item.getSize() > 68 &&
               item.getPtr()[0] == 0x30 &&
               item.getPtr()[2] == 0x02) {
               sigs.push_back(item);
               break;
            }
         }
      }
      ASSERT_EQ(sigs.size(), 3ULL);
   }

   //resolve spender
   {
      signer_inject.setFeed(assetFeed);
      signer_inject.resolvePublicData();
      EXPECT_FALSE(signer_inject.isResolved());
      EXPECT_FALSE(signer_inject.isSigned());
      EXPECT_FALSE(signer_inject.verify());

      signer_inject.resetFeed();
      auto assetFeed5 = std::make_shared<ResolverFeed_AssetWalletSingle>(assetWlt_2);
      signer_inject.setFeed(assetFeed5);
      signer_inject.resolvePublicData();
      EXPECT_TRUE(signer_inject.isResolved());
      EXPECT_FALSE(signer_inject.isSigned());
      EXPECT_FALSE(signer_inject.verify());
   }

   //inject sigs & verify
   {
      //ms sigs
      signer_inject.injectSignature(0, sigs[0], 0);
      signer_inject.injectSignature(0, sigs[1], 1);

      //single sig for second input
      signer_inject.injectSignature(1, sigs[2]);

      //verify
      EXPECT_TRUE(signer_inject.isResolved());
      EXPECT_TRUE(signer_inject.isSigned());
      EXPECT_TRUE(signer_inject.verify());
   }

   auto zcHash = signer3.getTxId();
   EXPECT_EQ(zcHash, signer_inject.getTxId());

   //broadcast the last one
   DBTestUtils::ZcVector zcVec;
   zcVec.push_back(tx1, 15000000);

   DBTestUtils::pushNewZc(theBDMt_, zcVec);
   DBTestUtils::waitOnNewZcSignal(clients_, bdvID);

   //grab ZC from DB and verify it again
   auto zc_from_db = DBTestUtils::getTxByHash(clients_, bdvID, zcHash);
   auto raw_tx = zc_from_db.serialize();
   auto bctx = BCTX::parse(raw_tx);
   TransactionVerifier tx_verifier(*bctx, unspentVec);
   ASSERT_TRUE(tx_verifier.evaluateState().isValid());

   //check balances
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrA, bdm), 50 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrB, bdm), 48 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrC, bdm), 55 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrD, bdm), 8  * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(TestChain::scrAddrE, bdm), 0  * COIN);

   EXPECT_EQ(DBTestUtils::getScrAddrBalance(addrVec[0], bdm), 9 * COIN);
   EXPECT_EQ(DBTestUtils::getScrAddrBalance(asset4_singlesig->getPrefixedHash(), bdm), 0 * COIN);
}

////////////////////////////////////////////////////////////////////////////////
class ExtrasTest : public ::testing::Test
{
protected:

   /////////////////////////////////////////////////////////////////////////////
   void SetUp() override
   {
      FileUtils::removeDirectory(homedir_);
      std::filesystem::create_directory(homedir_);

      Config::DBSettings::setServiceType(SERVICE_UNITTEST);
      Config::parseArgs({
         "--offline",
         "--testnet",
         "--datadir=./fakehomedir",
         "--satoshi-datadir=./blkfiletest" },
         Config::ProcessType::DB);

      wallet1id = "wallet1";
      wallet2id = "wallet2";
   }

   /////////////////////////////////////////////////////////////////////////////
   void TearDown() override
   {
      FileUtils::removeDirectory(homedir_);
      Config::reset();
      CLEANUP_ALL_TIMERS();
   }

   std::filesystem::path homedir_{"./fakehomedir"sv};
   std::string wallet1id;
   std::string wallet2id;
};

#if 0
////////////////////////////////////////////////////////////////////////////////
TEST_F(ExtrasTest, Serialization)
{
   //resolver
   auto feed = make_shared<ResolverUtils::TestResolverFeed>();

   //create some private keys
   unsigned keyCount = 11;
   std::vector<SecureBinaryData> privKeys;
   for (unsigned i=0; i<keyCount; i++) {
      //generate the key
      privKeys.emplace_back(CryptoPRNG::generateRandom(32));

      //populate the feed
      feed->addPrivKey(privKeys.back(), true);
   }

   //compute the pubekys
   std::vector<SecureBinaryData> pubKeys;
   for (auto& privKey : privKeys) {
      pubKeys.emplace_back(CryptoECDSA().ComputePublicKey(privKey, true));
   }

   //create recipients
   std::vector<BinaryData> hashes;
   std::vector<std::shared_ptr<ScriptRecipient>> recipients;
   std::vector<UTXO> utxos;

   //P2WPKH
   for (unsigned i=0; i<6; i++) {
      const auto& pubKey = pubKeys[i];

      hashes.emplace_back(BtcUtils::getHash160(pubKey));
      recipients.emplace_back(make_shared<Recipient_P2WPKH>(hashes.back(), COIN));

      UTXO utxo;
      utxo.unserializeRaw(recipients.back()->getSerializedScript());
      utxo.txHash_ = CryptoPRNG::generateRandom(32);
      utxo.txOutIndex_ = 0;
      utxos.emplace_back(move(utxo));
   }

   //Nested P2WPKH
   {
      const auto& pubKey = pubKeys[6];

      hashes.emplace_back(BtcUtils::getHash160(pubKey));
      auto script = BtcUtils::getP2WPKHOutputScript(hashes.back());
      hashes.emplace_back(BtcUtils::getHash160(script));
      recipients.emplace_back(make_shared<Recipient_P2SH>(hashes.back(), 2 * COIN));

      feed->addValPair(hashes.back(), script);

      UTXO utxo;
      utxo.unserializeRaw(recipients.back()->getSerializedScript());
      utxo.txHash_ = CryptoPRNG::generateRandom(32);
      utxo.txOutIndex_ = 0;
      utxos.emplace_back(move(utxo));
   }

   //P2PKH
   {
      const auto& pubKey = pubKeys[7];

      hashes.emplace_back(BtcUtils::getHash160(pubKey));
      recipients.emplace_back(make_shared<Recipient_P2PKH>(hashes.back(), 3 * COIN));

      UTXO utxo;
      utxo.unserializeRaw(recipients.back()->getSerializedScript());
      utxo.txHash_ = CryptoPRNG::generateRandom(32);
      utxo.txOutIndex_ = 0;
      utxos.emplace_back(move(utxo));
   }

   //Nested P2PK
   {
      const auto& pubKey = pubKeys[8];
      auto script = BtcUtils::getP2PKScript(pubKey);
      hashes.emplace_back(BtcUtils::getHash160(script));
      recipients.emplace_back(make_shared<Recipient_P2SH>(hashes.back(), 10 * COIN));

      feed->addValPair(hashes.back(), script);

      UTXO utxo;
      utxo.unserializeRaw(recipients.back()->getSerializedScript());
      utxo.txHash_ = CryptoPRNG::generateRandom(32);
      utxo.txOutIndex_ = 0;
      utxos.emplace_back(move(utxo));
   }

   //P2WSH multisig
   {
      const auto& pubKey1 = pubKeys[9];
      const auto& pubKey2 = pubKeys[10];

      //create ms script
      BinaryWriter msWriter;
      msWriter.put_uint8_t(OP_1);
      
      msWriter.put_uint8_t(33);
      msWriter.put_BinaryData(pubKey1);

      msWriter.put_uint8_t(33);
      msWriter.put_BinaryData(pubKey2);

      msWriter.put_uint8_t(OP_2);
      msWriter.put_uint8_t(OP_CHECKMULTISIG);

      //hash it
      auto msScript = msWriter.getDataRef();
      auto msHash = BtcUtils::getSha256(msScript);

      hashes.emplace_back(msHash);
      recipients.emplace_back(make_shared<Recipient_P2WSH>(hashes.back(), 5 * COIN));

      UTXO utxo;
      utxo.unserializeRaw(recipients.back()->getSerializedScript());
      utxo.txHash_ = CryptoPRNG::generateRandom(32);
      utxo.txOutIndex_ = 0;
      utxos.emplace_back(move(utxo));
   }


   /*
   Demonstrate the good case, with spender resolution and state restore
   at deserialization time.

   Note: we're not attacking the protobuf serialization, that's 
   covered by protobuf itself. We're attacking the data carried by the 
   protobuf message directly, i.e. this is a valid SignerState message, 
   but it carries corrupt Signer data.
   */
   Signer signer1;
   signer1.setFeed(feed);

   for (unsigned i=0; i<3; i++) {
      signer1.addSpender(make_shared<ScriptSpender>(utxos[i]));
   }

   for (unsigned i=3; i<6; i++) {
      signer1.addRecipient(recipients[i]);
   }

   signer1.resolvePublicData();
   EXPECT_TRUE(signer1.isResolved());
   EXPECT_FALSE(signer1.isSigned());
   EXPECT_FALSE(signer1.verify());

   auto serState = signer1.serializeState();
   Signer signer2;
   signer2.deserializeState(serState);

   EXPECT_TRUE(signer2.isResolved());
   EXPECT_FALSE(signer2.isSigned());
   EXPECT_FALSE(signer2.verify());

   /*attack spender header*/

   //version
   {
      class BadSpender_Header_Version : public ScriptSpender
      {
      private:
         const unsigned int counter_;

      protected:
         void serializeStateHeader(const BinaryData& protoMsg) const override
         {
            if (counter_ == 0) {
               protoMsg.set_version_max(10);
            } else {
               protoMsg.set_version_max(SCRIPT_SPENDER_VERSION_MAX);
            }

            if (counter_ == 1) {
               protoMsg.set_version_min(20);
            } else {
               protoMsg.set_version_min(SCRIPT_SPENDER_VERSION_MIN);
            }

            protoMsg.set_legacy_status((uint8_t)SpenderStatus::Empty);
            protoMsg.set_segwit_status((uint8_t)SpenderStatus::Resolved);

            protoMsg.set_sighash_type((uint8_t)SIGHASH_ALL);
            protoMsg.set_sequence(UINT32_MAX);

            protoMsg.set_is_p2sh(false);
            protoMsg.set_is_csv(false);
            protoMsg.set_is_cltv(false);
         }

      public:
         BadSpender_Header_Version(const UTXO& utxo, unsigned counter) :
            ScriptSpender(utxo), counter_(counter)
         {}
      };

      //max version, first spender
      {
         Signer signer3;
         signer3.setFeed(feed);

         //this spender will serialize with a corrupt header
         signer3.addSpender(make_shared<BadSpender_Header_Version>(utxos[0], 0));

         //regular spenders
         for (unsigned i=1; i<3; i++) {
            signer3.addSpender(make_shared<ScriptSpender>(utxos[i]));
         }

         //regular recipients
         for (unsigned i=3; i<6; i++) {
            signer3.addRecipient(recipients[i]);
         }

         signer3.resolvePublicData();
         auto serState2 = signer3.serializeState();

         try {
            Signer signer4(serState2);
            ASSERT_TRUE(false);
         } catch (const SignerDeserializationError& e) {
            EXPECT_EQ(e.what(), string("serialized spender version mismatch"));
         }
      }

      //min version, last spender
      {
         Signer signer3;
         signer3.setFeed(feed);

         //regular spenders
         for (unsigned i=0; i<2; i++) {
            signer3.addSpender(make_shared<ScriptSpender>(utxos[i]));
         }

         //this spender will serialize with a corrupt header
         signer3.addSpender(make_shared<BadSpender_Header_Version>(utxos[2], 1));

         //regular recipients
         for (unsigned i=3; i<6; i++) {
            signer3.addRecipient(recipients[i]);
         }

         signer3.resolvePublicData();
         auto serState2 = signer3.serializeState();

         try {
            Signer signer4(serState2);
            ASSERT_TRUE(false);
         } catch (const SignerDeserializationError& e) {
            EXPECT_EQ(e.what(), string("serialized spender version mismatch"));
         }
      }
   }

   //resolved status
   {
      class BadSpender_Header_Status : public ScriptSpender
      {
      private:
         const unsigned counter_ = 0;

      protected:
         void serializeStateHeader(
            Codec_SignerState::ScriptSpenderState& protoMsg) const override
         {
            protoMsg.set_version_max(SCRIPT_SPENDER_VERSION_MAX);
            protoMsg.set_version_min(SCRIPT_SPENDER_VERSION_MIN);

            if (counter_ == 0)
               protoMsg.set_legacy_status((uint8_t)30);
            else 
               protoMsg.set_legacy_status((uint8_t)SpenderStatus::Empty);

            if (counter_ == 1)
               protoMsg.set_segwit_status((uint8_t)SpenderStatus::Signed);
            else
               protoMsg.set_segwit_status((uint8_t)SpenderStatus::Resolved);

            protoMsg.set_sighash_type((uint8_t)SIGHASH_ALL);
            protoMsg.set_sequence(UINT32_MAX);

            protoMsg.set_is_p2sh(false);
            protoMsg.set_is_csv(false);
            protoMsg.set_is_cltv(false);
         }

      public:
         BadSpender_Header_Status(const UTXO& utxo, unsigned counter) :
            ScriptSpender(utxo), counter_(counter)
         {}
      };

      //bogus legacy status, first spender
      {
         Signer signer3;
         signer3.setFeed(feed);

         //this spender will serialize with a corrupt header
         signer3.addSpender(make_shared<BadSpender_Header_Status>(utxos[0], 0));

         //regular spenders
         for (unsigned i=1; i<3; i++)
            signer3.addSpender(make_shared<ScriptSpender>(utxos[i]));  

         //regular recipients
         for (unsigned i=3; i<6; i++)
            signer3.addRecipient(recipients[i]);

         signer3.resolvePublicData();
         auto serState2 = signer3.serializeState();

         try
         {
            Signer signer4(serState2);
            ASSERT_TRUE(false);
         }
         catch (const SignerDeserializationError& e)
         {
            EXPECT_EQ(e.what(), string("unserialized spender has inconsistent state"));
         }
      }

      //segwit status as signed, last spender
      {
         Signer signer3;
         signer3.setFeed(feed);

         //regular spenders
         for (unsigned i=0; i<2; i++)
            signer3.addSpender(make_shared<ScriptSpender>(utxos[i]));

         //this spender will serialize with a corrupt header
         signer3.addSpender(make_shared<BadSpender_Header_Status>(utxos[2], 1));
         
         //regular recipients
         for (unsigned i=3; i<6; i++)
            signer3.addRecipient(recipients[i]);

         signer3.resolvePublicData();
         auto serState2 = signer3.serializeState();

         try
         {
            Signer signer4(serState2);
            ASSERT_TRUE(false);
         }
         catch (const SignerDeserializationError& e)
         {
            EXPECT_EQ(e.what(), string("unserialized spender has inconsistent state"));
         }
      }
   }

   /*attack utxo/outpoint*/
   {
      class BadSpender_Utxo : public ScriptSpender
      {
      private:
         const unsigned counter_ = 0;

      protected:
         void serializeStateUtxo(
            Codec_SignerState::ScriptSpenderState& protoMsg) const override
         {
            switch (counter_)
            {
            case 0:
            {
               //utxo script size mismatch
               auto utxoProto = protoMsg.mutable_utxo();
               utxoProto->set_value(COIN);
               BinaryWriter bw;
               bw.put_var_int(50);
               bw.put_BinaryData(CryptoPRNG::generateRandom(27));
               auto script = bw.getDataRef();
               utxoProto->set_script(script.getPtr(), script.getSize());

               utxoProto->set_txheight(utxo_.txHeight_);
               utxoProto->set_txindex(utxo_.txIndex_);
               utxoProto->set_txoutindex(utxo_.txOutIndex_);
               utxoProto->set_txhash(utxo_.txHash_.getPtr(), utxo_.txHash_.getSize());

               break;
            }

            case 1:
            {
               //utxo script size mismatch, size as 3 bytes varint
               auto utxoProto = protoMsg.mutable_utxo();
               utxoProto->set_value(COIN);
               BinaryWriter bw;
               bw.put_var_int(10000);
               bw.put_BinaryData(CryptoPRNG::generateRandom(100));
               auto script = bw.getDataRef();
               utxoProto->set_script(script.getPtr(), script.getSize());

               utxoProto->set_txheight(utxo_.txHeight_);
               utxoProto->set_txindex(utxo_.txIndex_);
               utxoProto->set_txoutindex(utxo_.txOutIndex_);
               utxoProto->set_txhash(utxo_.txHash_.getPtr(), utxo_.txHash_.getSize());

               break;
            }

            case 2:
            {
               //utxo hash isn't 32 bytes
               auto utxoProto = protoMsg.mutable_utxo();
               utxoProto->set_value(COIN);
               utxoProto->set_script(utxo_.script_.getPtr(), utxo_.script_.getSize());

               utxoProto->set_txheight(utxo_.txHeight_);
               utxoProto->set_txindex(utxo_.txIndex_);
               utxoProto->set_txoutindex(utxo_.txOutIndex_);
               auto invalid_hash = CryptoPRNG::generateRandom(15);
               utxoProto->set_txhash(invalid_hash.getPtr(), invalid_hash.getSize());

               break;
            }
            
            case 3:
            {
               //repeat outpoint hash & id, different value
               auto utxoProto = protoMsg.mutable_utxo();
               auto fake_val = CryptoPRNG::generateRandom(8);
               auto val_int = (uint64_t*)fake_val.getPtr();
               utxoProto->set_value(*val_int);
               utxoProto->set_script(utxo_.script_.getPtr(), utxo_.script_.getSize());

               utxoProto->set_txheight(utxo_.txHeight_);
               utxoProto->set_txindex(utxo_.txIndex_);
               utxoProto->set_txoutindex(utxo_.txOutIndex_);
               utxoProto->set_txhash(utxo_.txHash_.getPtr(), utxo_.txHash_.getSize());

               break;
            }
            
            case 4:
            {
               //outpoint hash isn't 32 bytes
               auto invalid_hash = CryptoPRNG::generateRandom(18);
               auto outpointProto = protoMsg.mutable_outpoint();
               outpointProto->set_txhash(invalid_hash.getPtr(), invalid_hash.getSize());
               outpointProto->set_txoutindex(utxo_.txOutIndex_);
               outpointProto->set_value(COIN);
               outpointProto->set_isspent(false);
               
               break;
            }
            
            default:
               throw runtime_error("invalid counter");
            }
         }

      public:
         BadSpender_Utxo(const vector<UTXO>& utxos, unsigned counter) :
            ScriptSpender(utxos[counter]), counter_(counter)
         {}
      };

      //bogus utxo script, first spender
      {
         Signer signer3;
         signer3.setFeed(feed);

         //this spender will serialize with a corrupt utxo script
         signer3.addSpender(make_shared<BadSpender_Utxo>(utxos, 0));

         //regular spenders
         for (unsigned i=1; i<3; i++)
            signer3.addSpender(make_shared<ScriptSpender>(utxos[i]));

         //regular recipients
         for (unsigned i=3; i<6; i++)
            signer3.addRecipient(recipients[i]);

         signer3.resolvePublicData();
         auto serState2 = signer3.serializeState();

         try
         {
            Signer signer4(serState2);
            ASSERT_TRUE(false);
         }
         catch (const SignerDeserializationError& e)
         {
            EXPECT_EQ(e.what(), string("unserialized spender has inconsistent state"));
         }
      }

      //bogus utxo script, last spender
      {
         Signer signer3;
         signer3.setFeed(feed);

         //regular spenders
         for (unsigned i=0; i<3; i++)
         {
            if (i == 1)
               continue;
            signer3.addSpender(make_shared<ScriptSpender>(utxos[i]));
         }

         //this spender will serialize with a corrupt utxo script
         signer3.addSpender(make_shared<BadSpender_Utxo>(utxos, 1));
         
         //regular recipients
         for (unsigned i=3; i<6; i++)
            signer3.addRecipient(recipients[i]);

         signer3.resolvePublicData();
         auto serState2 = signer3.serializeState();

         try
         {
            Signer signer4(serState2);
            ASSERT_TRUE(false);
         }
         catch (const SignerDeserializationError& e)
         {
            EXPECT_EQ(e.what(), string("unserialized spender has inconsistent state"));
         }
      }

      //bogus utxo hash, first spender
      {
         Signer signer3;
         signer3.setFeed(feed);

         //this spender will serialize with a corrupt utxo hash
         signer3.addSpender(make_shared<BadSpender_Utxo>(utxos, 2));

         //regular spenders
         for (unsigned i=0; i<3; i++)
         {
            if (i==2)
               continue;
            signer3.addSpender(make_shared<ScriptSpender>(utxos[i]));
         }

         //regular recipients
         for (unsigned i=3; i<6; i++)
            signer3.addRecipient(recipients[i]);

         signer3.resolvePublicData();
         auto serState2 = signer3.serializeState();

         try
         {
            Signer signer4(serState2);
            ASSERT_TRUE(false);
         }
         catch (const runtime_error& e)
         {
            EXPECT_EQ(e.what(), string("invalid utxo hash size"));
         }
      }

      //bogus utxo hash, first spender
      {
         Signer signer3;
         signer3.setFeed(feed);

         //this spender will serialize with an invalid outpoint
         signer3.addSpender(make_shared<BadSpender_Utxo>(utxos, 4));

         //regular spenders
         for (unsigned i=0; i<2; i++)
         {
            signer3.addSpender(make_shared<ScriptSpender>(utxos[i]));
         }

         //regular recipients
         for (unsigned i=3; i<6; i++)
            signer3.addRecipient(recipients[i]);

         signer3.resolvePublicData();
         auto serState2 = signer3.serializeState();

         try
         {
            Signer signer4(serState2);
            ASSERT_TRUE(false);
         }
         catch (const SignerDeserializationError& e)
         {
            EXPECT_EQ(e.what(), string("invalid outpoint hash"));
         }
      }
   }

   /*attack resolution stack*/

   //legacy script
   {
      class BadSpender_LegacyPubkey : public ScriptSpender
      {
         const unsigned counter_;
         BinaryData goodSigScript_;

      protected:
         void serializeLegacyState(
            Codec_SignerState::ScriptSpenderState& protoMsg) const override
         {
            switch (counter_)
            {
            case 0:
            {
               //overshoot pubkey size header
               BinaryRefReader brr(goodSigScript_);

               //skip sig
               auto len = brr.get_var_int();
               brr.advance(len);
               auto pos = brr.getPosition();

               //corrupt the pubkey size header
               auto ptr = (uint8_t*)goodSigScript_.getPtr();
               if (ptr[pos] != 33)
                  throw runtime_error("invalid pubkey size in good sigscript");
               ptr[pos] = 51;

               protoMsg.set_sig_script(goodSigScript_.getPtr(), goodSigScript_.getSize());
               break;
            }

            case 1:
            {
               //undershoot pubkey size header
               BinaryRefReader brr(goodSigScript_);

               //skip sig
               auto len = brr.get_var_int();
               brr.advance(len);
               auto pos = brr.getPosition();

               //corrupt the pubkey size header
               auto ptr = (uint8_t*)goodSigScript_.getPtr();
               if (ptr[pos] != 33)
                  throw runtime_error("invalid pubkey size in good sigscript");
               ptr[pos] = 20;

               protoMsg.set_sig_script(goodSigScript_.getPtr(), goodSigScript_.getSize());
               break;
            }

            case 2:
            {
               //overshoot sig size header
               auto ptr = (uint8_t*)goodSigScript_.getPtr();
               ptr[0] = 91;

               protoMsg.set_sig_script(goodSigScript_.getPtr(), goodSigScript_.getSize());
               break;
            }

            case 3:
            {
               //undershoot sig size header
               auto ptr = (uint8_t*)goodSigScript_.getPtr();
               ptr[0] = 31;

               protoMsg.set_sig_script(goodSigScript_.getPtr(), goodSigScript_.getSize());
               break;
            }

            case 4:
            {
               //undershoot R size header
               auto ptr = (uint8_t*)goodSigScript_.getPtr();
               ptr[4] = 10;

               protoMsg.set_sig_script(goodSigScript_.getPtr(), goodSigScript_.getSize());
               break;
            }

            case 5:
            {
               //overshoot S size header
               auto ptr = (uint8_t*)goodSigScript_.getPtr();
               ptr[4] = 58;

               protoMsg.set_sig_script(goodSigScript_.getPtr(), goodSigScript_.getSize());
               break;
            }

            case 6:
            {
               //corrupt R int flag
               auto ptr = (uint8_t*)goodSigScript_.getPtr();
               ptr[3] = 60;

               protoMsg.set_sig_script(goodSigScript_.getPtr(), goodSigScript_.getSize());
               break;
            }

            case 7:
            {
               protoMsg.set_sig_script(goodSigScript_.getPtr(), goodSigScript_.getSize() - 10);
               break;
            }

            case 8:
            {
               //corrupt the p2pk preimage
               BinaryRefReader brr(goodSigScript_);

               //skip sig
               auto len = brr.get_var_int();
               brr.advance(len + 5);
               auto pos = brr.getPosition();

               //corrupt the p2pk preimage
               auto ptr = (uint8_t*)goodSigScript_.getPtr();
               ptr[pos] = 50;
               ptr[pos +1] = 50;
               ptr[pos +2] = 50;

               protoMsg.set_sig_script(goodSigScript_.getPtr(), goodSigScript_.getSize());
               break;
            }

            default:
               throw runtime_error("invalid counter");
            }
         }

      public:
         BadSpender_LegacyPubkey(const UTXO& utxo, unsigned counter) :
            ScriptSpender(utxo), counter_(counter)
         {}

         BinaryData& getGoodSigScriptReference(void)
         {
            return goodSigScript_;
         }
      };

      //p2pkh sigscript, pubkey size headar overshoot
      {
         Signer signer3;
         signer3.setFeed(feed);

         //this spender will serialize with a corrupt sigscript
         auto badSpender = make_shared<BadSpender_LegacyPubkey>(utxos[7], 0);
         auto& goodSigScript = badSpender->getGoodSigScriptReference();
         signer3.addSpender(badSpender);

         //regular spenders
         for (unsigned i=1; i<3; i++)
         {
            signer3.addSpender(make_shared<ScriptSpender>(utxos[i]));
         }

         //regular recipients
         for (unsigned i=3; i<6; i++)
            signer3.addRecipient(recipients[i]);

         signer3.sign();

         EXPECT_TRUE(signer3.isResolved());
         EXPECT_TRUE(signer3.isSigned());
         EXPECT_TRUE(signer3.verify());

         {
            //get good sig
            auto rawTx = signer3.serializeSignedTx();
            Tx tx(rawTx);
            auto txinCopy = tx.getTxInCopy(0);
            goodSigScript = txinCopy.getScript();
         }

         auto serState2 = signer3.serializeState();
         try
         {
            Signer signer4(serState2);
            ASSERT_TRUE(false);
         }
         catch (const runtime_error& e)
         {
            EXPECT_EQ(e.what(), string("unserialized spender has inconsistent state"));
         }
      }

      //p2pkh sigscript, pubkey size header undershoot
      {
         Signer signer3;
         signer3.setFeed(feed);

         //this spender will serialize with a corrupt sigscript
         auto badSpender = make_shared<BadSpender_LegacyPubkey>(utxos[7], 1);
         auto& goodSigScript = badSpender->getGoodSigScriptReference();
         signer3.addSpender(badSpender);

         //regular spenders
         for (unsigned i=1; i<3; i++)
         {
            signer3.addSpender(make_shared<ScriptSpender>(utxos[i]));
         }

         //regular recipients
         for (unsigned i=3; i<6; i++)
            signer3.addRecipient(recipients[i]);

         signer3.sign();

         EXPECT_TRUE(signer3.isResolved());
         EXPECT_TRUE(signer3.isSigned());
         EXPECT_TRUE(signer3.verify());

         {
            //get good sig
            auto rawTx = signer3.serializeSignedTx();
            Tx tx(rawTx);
            auto txinCopy = tx.getTxInCopy(0);
            goodSigScript = txinCopy.getScript();
         }

         auto serState2 = signer3.serializeState();
         try
         {
            Signer signer4(serState2);
            ASSERT_TRUE(false);
         }
         catch (const runtime_error& e)
         {
            EXPECT_EQ(e.what(), string("unserialized spender has inconsistent state"));
         }
      }

      //p2pkh sigscript, sig size header overshoot
      {
         Signer signer3;
         signer3.setFeed(feed);

         //this spender will serialize with a corrupt sigscript
         auto badSpender = make_shared<BadSpender_LegacyPubkey>(utxos[7], 2);
         auto& goodSigScript = badSpender->getGoodSigScriptReference();
         signer3.addSpender(badSpender);

         //regular spenders
         for (unsigned i=1; i<3; i++)
         {
            signer3.addSpender(make_shared<ScriptSpender>(utxos[i]));
         }

         //regular recipients
         for (unsigned i=3; i<6; i++)
            signer3.addRecipient(recipients[i]);

         signer3.sign();

         EXPECT_TRUE(signer3.isResolved());
         EXPECT_TRUE(signer3.isSigned());
         EXPECT_TRUE(signer3.verify());

         {
            //get good sig
            auto rawTx = signer3.serializeSignedTx();
            Tx tx(rawTx);
            auto txinCopy = tx.getTxInCopy(0);
            goodSigScript = txinCopy.getScript();
         }

         auto serState2 = signer3.serializeState();
         try
         {
            Signer signer4(serState2);
            ASSERT_TRUE(false);
         }
         catch (const runtime_error& e)
         {
            EXPECT_EQ(e.what(), string("unserialized spender has inconsistent state"));
         }
      }

      //p2pkh sigscript, sig size header undershoot
      {
         Signer signer3;
         signer3.setFeed(feed);

         //this spender will serialize with a corrupt sigscript
         auto badSpender = make_shared<BadSpender_LegacyPubkey>(utxos[7], 3);
         auto& goodSigScript = badSpender->getGoodSigScriptReference();
         signer3.addSpender(badSpender);

         //regular spenders
         for (unsigned i=1; i<3; i++)
         {
            signer3.addSpender(make_shared<ScriptSpender>(utxos[i]));
         }

         //regular recipients
         for (unsigned i=3; i<6; i++)
            signer3.addRecipient(recipients[i]);

         signer3.sign();

         EXPECT_TRUE(signer3.isResolved());
         EXPECT_TRUE(signer3.isSigned());
         EXPECT_TRUE(signer3.verify());

         {
            //get good sig
            auto rawTx = signer3.serializeSignedTx();
            Tx tx(rawTx);
            auto txinCopy = tx.getTxInCopy(0);
            goodSigScript = txinCopy.getScript();
         }

         auto serState2 = signer3.serializeState();
         try
         {
            Signer signer4(serState2);
            ASSERT_TRUE(false);
         }
         catch (const runtime_error& e)
         {
            EXPECT_EQ(e.what(), string("unserialized spender has inconsistent state"));
         }
      }

      //p2pkh sigscript, sig R size header undershoot
      {
         Signer signer3;
         signer3.setFeed(feed);

         //this spender will serialize with a corrupt sigscript
         auto badSpender = make_shared<BadSpender_LegacyPubkey>(utxos[7], 4);
         auto& goodSigScript = badSpender->getGoodSigScriptReference();
         signer3.addSpender(badSpender);

         //regular spenders
         for (unsigned i=1; i<3; i++)
         {
            signer3.addSpender(make_shared<ScriptSpender>(utxos[i]));
         }

         //regular recipients
         for (unsigned i=3; i<6; i++)
            signer3.addRecipient(recipients[i]);

         signer3.sign();

         EXPECT_TRUE(signer3.isResolved());
         EXPECT_TRUE(signer3.isSigned());
         EXPECT_TRUE(signer3.verify());

         {
            //get good sig
            auto rawTx = signer3.serializeSignedTx();
            Tx tx(rawTx);
            auto txinCopy = tx.getTxInCopy(0);
            goodSigScript = txinCopy.getScript();
         }

         auto serState2 = signer3.serializeState();
         try
         {
            Signer signer4(serState2);
            EXPECT_TRUE(signer4.isResolved());
            EXPECT_TRUE(signer4.isSigned());
            EXPECT_FALSE(signer4.verify());
         }
         catch (const runtime_error& e)
         {
            ASSERT_TRUE(false);
         }
      }

      //p2pkh sigscript, sig S size header overshoot
      {
         Signer signer3;
         signer3.setFeed(feed);

         //this spender will serialize with a corrupt sigscript
         auto badSpender = make_shared<BadSpender_LegacyPubkey>(utxos[7], 5);
         auto& goodSigScript = badSpender->getGoodSigScriptReference();
         signer3.addSpender(badSpender);

         //regular spenders
         for (unsigned i=1; i<3; i++)
         {
            signer3.addSpender(make_shared<ScriptSpender>(utxos[i]));
         }

         //regular recipients
         for (unsigned i=3; i<6; i++)
            signer3.addRecipient(recipients[i]);

         signer3.sign();

         EXPECT_TRUE(signer3.isResolved());
         EXPECT_TRUE(signer3.isSigned());
         EXPECT_TRUE(signer3.verify());

         {
            //get good sig
            auto rawTx = signer3.serializeSignedTx();
            Tx tx(rawTx);
            auto txinCopy = tx.getTxInCopy(0);
            goodSigScript = txinCopy.getScript();
         }

         auto serState2 = signer3.serializeState();
         try
         {
            Signer signer4(serState2);
            EXPECT_TRUE(signer4.isResolved());
            EXPECT_TRUE(signer4.isSigned());
            EXPECT_FALSE(signer4.verify());
         }
         catch (const runtime_error& e)
         {
            ASSERT_TRUE(false);
         }
      }

      //p2pkh sigscript, sig S size header overshoot
      {
         Signer signer3;
         signer3.setFeed(feed);

         //this spender will serialize with a corrupt sigscript
         auto badSpender = make_shared<BadSpender_LegacyPubkey>(utxos[7], 6);
         auto& goodSigScript = badSpender->getGoodSigScriptReference();
         signer3.addSpender(badSpender);
         
         //regular spenders
         for (unsigned i=1; i<3; i++)
         {
            signer3.addSpender(make_shared<ScriptSpender>(utxos[i]));
         }

         //regular recipients
         for (unsigned i=3; i<6; i++)
            signer3.addRecipient(recipients[i]);

         signer3.sign();

         EXPECT_TRUE(signer3.isResolved());
         EXPECT_TRUE(signer3.isSigned());
         EXPECT_TRUE(signer3.verify());

         {
            //get good sig
            auto rawTx = signer3.serializeSignedTx();
            Tx tx(rawTx);
            auto txinCopy = tx.getTxInCopy(0);
            goodSigScript = txinCopy.getScript();
         }

         auto serState2 = signer3.serializeState();
         try
         {
             signer4(serState2);
            ASSERT_TRUE(false);
         }
         catch (const runtime_error& e)
         {
            EXPECT_EQ(e.what(), string("unserialized spender has inconsistent state"));
         }
      }

      //nested p2pk, undershoot preimage
      {
         Signer signer3;
         signer3.setFeed(feed);

         //this spender will serialize with a corrupt sigscript
         auto badSpender = make_shared<BadSpender_LegacyPubkey>(utxos[8], 7);
         auto& goodSigScript = badSpender->getGoodSigScriptReference();
         signer3.addSpender(badSpender);

         //regular spenders
         for (unsigned i=1; i<3; i++)
         {
            signer3.addSpender(make_shared<ScriptSpender>(utxos[i]));
         }

         //regular recipients
         for (unsigned i=3; i<6; i++)
            signer3.addRecipient(recipients[i]);

         signer3.sign();

         EXPECT_TRUE(signer3.isResolved());
         EXPECT_TRUE(signer3.isSigned());
         EXPECT_TRUE(signer3.verify());

         {
            //get good sig
            auto rawTx = signer3.serializeSignedTx();
            Tx tx(rawTx);
            auto txinCopy = tx.getTxInCopy(0);
            goodSigScript = txinCopy.getScript();
         }

         auto serState2 = signer3.serializeState();
         try
         {
            Signer signer4(serState2);
            ASSERT_TRUE(false);
         }
         catch (const runtime_error& e)
         {
            EXPECT_EQ(e.what(), string("unserialized spender has inconsistent state"));
         }
      }

      //nested p2pk, corrupt preimage
      {
         Signer signer3;
         signer3.setFeed(feed);

         //this spender will serialize with a corrupt sigscript
         auto badSpender = make_shared<BadSpender_LegacyPubkey>(utxos[8], 8);
         auto& goodSigScript = badSpender->getGoodSigScriptReference();
         signer3.addSpender(badSpender);

         //regular spenders
         for (unsigned i=1; i<3; i++)
         {
            signer3.addSpender(make_shared<ScriptSpender>(utxos[i]));
         }

         //regular recipients
         for (unsigned i=3; i<6; i++)
            signer3.addRecipient(recipients[i]);

         signer3.sign();

         EXPECT_TRUE(signer3.isResolved());
         EXPECT_TRUE(signer3.isSigned());
         EXPECT_TRUE(signer3.verify());

         {
            //get good sig
            auto rawTx = signer3.serializeSignedTx();
            Tx tx(rawTx);
            auto txinCopy = tx.getTxInCopy(0);
            goodSigScript = txinCopy.getScript();
         }

         auto serState2 = signer3.serializeState();
         try
         {
            Signer signer4(serState2);
            ASSERT_TRUE(false);
         }
         catch (const runtime_error& e)
         {
            EXPECT_EQ(e.what(), string("unserialized spender has inconsistent state"));
         }
      }
   }

   //legacy stack
   {

   }

   //witness data
   {
      //p2wsh multisig, attack 1 sig

      //nested p2wpkh, preimage
   }

   //witness stack
   {}

   /*recipients*/

   //recipient script size headers

   //recipient value mismatch

   //recipient count

   //recipient ordering
}
#endif

////////////////////////////////////////////////////////////////////////////////
TEST_F(ExtrasTest, PSBT)
{
   //
   auto getUtxoFromRawTx = [](const BinaryDataRef rawTx, unsigned index)->UTXO
   {
      Tx tx(rawTx);

      auto hash = tx.getThisHash();
      auto txOut = tx.getTxOutCopy(index);

      UTXO utxo(
         txOut.getAmount(),
         UINT16_MAX, UINT16_MAX, index,
         hash, txOut.getScript());

      return utxo;
   };

   //
   auto createSigner = []()->Signer
   {
      Signer signer;
      signer.setVersion(2);

      {
         //read hash hexits
         auto hash = READHEX("75ddabb27b8845f5247975c8a5ba7c6f336c4570708ebe230caf6db5217ae858");

         //flip endianess
         BinaryData hashBE; hashBE.resize(32);
         auto hashPtr = hash.getPtr();
         auto hashBEPtr = (uint8_t*)hashBE.getPtr();
         for (unsigned i=0; i<32; i++)
            hashBEPtr[i] = hashPtr[31-i];

         //create spender
         signer.addSpender(std::make_shared<ScriptSpender>(hashBE, 0));
      }

      {
         //read hash hexits
         auto hash = READHEX("1dea7cd05979072a3578cab271c02244ea8a090bbb46aa680a65ecd027048d83");

         //flip endianess
         BinaryData hashBE; hashBE.resize(32);
         auto hashPtr = hash.getPtr();
         auto hashBEPtr = (uint8_t*)hashBE.getPtr();
         for (unsigned i=0; i<32; i++)
            hashBEPtr[i] = hashPtr[31-i];

         //create spender
         signer.addSpender(std::make_shared<ScriptSpender>(hashBE, 1));
      }

      {
         auto hash = READHEX("d85c2b71d0060b09c9886aeb815e50991dda124d");
         signer.addRecipient(std::make_shared<Recipient_P2WPKH>(hash, 149990000));
      }

      {
         auto hash = READHEX("00aea9a2e5f0f876a588df5546e8742d1d87008f");
         signer.addRecipient(std::make_shared<Recipient_P2WPKH>(hash, 100000000));
      }

      return signer;
   };

   //
   //BitcoinSettings::selectNetwork(NETWORK_MODE_TESTNET);
   auto b58seed = SecureBinaryData::fromString(
      "tprv8ZgxMBicQKsPd9TeAdPADNnSyH9SSUUbTVeFszDE23Ki6TBB5nCefAdHkK8Fm3qMQR6sHwA56zqRmKmxnHk37JkiFzvncDqoKmPWubu7hDF");

   //create a wallet from that seed to test bip32 on the fly derivation
   Wallets::IO::CreateWalletParams params{
      homedir_,
      Passphrase::SetNew{1ms, 0, {}},
      Passphrase::SetNew{1ms, 0, {}},
      nullptr, 0
   };
   auto wallet = Wallets::AssetWallet_Single::createFromSeed(
      Seeds::ClearTextSeed_BIP32::fromBase58(b58seed),
      params);

   //create node
   BIP32_Node node;
   node.initFromBase58(b58seed);
   auto masterFingerprint = node.getThisFingerprint();

   // 0'/0'
   node.derivePrivate(0x80000000);
   node.derivePrivate(0x80000000);

   //generate assets
   unsigned keyCount = 6;
   std::vector<SecureBinaryData> privKeys;
   std::vector<BinaryData> pubKeys;
   for (unsigned i=0; i<keyCount; i++)
   {
      auto nodeCopy = node;
      unsigned derStep = i ^ 0x80000000;
      nodeCopy.derivePrivate(derStep);
      privKeys.emplace_back(nodeCopy.movePrivateKey());
      pubKeys.emplace_back(
         Cryptography::ECDSA::computePublicKey(privKeys.back(), true));
   }

   auto supportingTx1 = READHEX("0200000000010158e87a21b56daf0c23be8e7070456c336f7cbaa5c8757924f545887bb2abdd7501000000171600145f275f436b09a8cc9a2eb2a2f528485c68a56323feffffff02d8231f1b0100000017a914aed962d6654f9a2b36608eb9d64d2b260db4f1118700c2eb0b0000000017a914b7f5faf40e3d40a5a459b1db3535f2b72fa921e88702483045022100a22edcc6e5bc511af4cc4ae0de0fcd75c7e04d8c1c3a8aa9d820ed4b967384ec02200642963597b9b1bc22c75e9f3e117284a962188bf5e8a74c895089046a20ad770121035509a48eb623e10aace8bfd0212fdb8a8e5af3c94b0b133b95e114cab89e4f7965000000");
   auto supportingTx2 = READHEX("0200000001aad73931018bd25f84ae400b68848be09db706eac2ac18298babee71ab656f8b0000000048473044022058f6fc7c6a33e1b31548d481c826c015bd30135aad42cd67790dab66d2ad243b02204a1ced2604c6735b6393e5b41691dd78b00f0c5942fb9f751856faa938157dba01feffffff0280f0fa020000000017a9140fb9463421696b82c833af241c78c17ddbde493487d0f20a270100000017a91429ca74f8a08f81999428185c97b5d852e4063f618765000000");
   auto utxo1_1 = getUtxoFromRawTx(supportingTx1, 1);

   //setup
   {
      auto signer = createSigner();

      //convert to PSBT & check vs test values
      auto psbt = signer.toPSBT();
      auto psbtTestVal = READHEX(
         "70736274ff01009a020000000258e87a21b56daf0c23be8e7070456c336f7cba"
         "a5c8757924f545887bb2abdd750000000000ffffffff838d0427d0ec650a68aa"
         "46bb0b098aea4422c071b2ca78352a077959d07cea1d0100000000ffffffff02"
         "70aaf00800000000160014d85c2b71d0060b09c9886aeb815e50991dda124d00"
         "e1f5050000000016001400aea9a2e5f0f876a588df5546e8742d1d87008f0000"
         "00000000000000");
      EXPECT_EQ(psbt, psbtTestVal);

      auto signer2 = Signer::fromPSBT(psbtTestVal);
      EXPECT_EQ(psbtTestVal, signer2.toPSBT());

      Signer signer3;
      signer3.deserializeState(signer.serializeState());
      EXPECT_EQ(psbtTestVal, signer3.toPSBT());
   }

   //resolve scripts
   BinaryData resolvedPSBT;
   {
      auto signer = createSigner();
      resolvedPSBT = READHEX(
         "70736274ff01009a020000000258e87a21b56daf0c23be8e7070456c336f7cba"
         "a5c8757924f545887bb2abdd750000000000ffffffff838d0427d0ec650a68aa"
         "46bb0b098aea4422c071b2ca78352a077959d07cea1d0100000000ffffffff02"
         "70aaf00800000000160014d85c2b71d0060b09c9886aeb815e50991dda124d00"
         "e1f5050000000016001400aea9a2e5f0f876a588df5546e8742d1d87008f0000"
         "0000000100bb0200000001aad73931018bd25f84ae400b68848be09db706eac2"
         "ac18298babee71ab656f8b0000000048473044022058f6fc7c6a33e1b31548d4"
         "81c826c015bd30135aad42cd67790dab66d2ad243b02204a1ced2604c6735b63"
         "93e5b41691dd78b00f0c5942fb9f751856faa938157dba01feffffff0280f0fa"
         "020000000017a9140fb9463421696b82c833af241c78c17ddbde493487d0f20a"
         "270100000017a91429ca74f8a08f81999428185c97b5d852e4063f6187650000"
         "00010304010000000104475221029583bf39ae0a609747ad199addd634fa6108"
         "559d6c5cd39b4c2183f1ab96e07f2102dab61ff49a14db6a7d02b0cd1fbb78fc"
         "4b18312b5b4e54dae4dba2fbfef536d752ae2206029583bf39ae0a609747ad19"
         "9addd634fa6108559d6c5cd39b4c2183f1ab96e07f10d90c6a4f000000800000"
         "008000000080220602dab61ff49a14db6a7d02b0cd1fbb78fc4b18312b5b4e54"
         "dae4dba2fbfef536d710d90c6a4f0000008000000080010000800001012000c2"
         "eb0b0000000017a914b7f5faf40e3d40a5a459b1db3535f2b72fa921e8870103"
         "040100000001042200208c2353173743b595dfb4a07b72ba8e42e3797da74e87"
         "fe7d9d7497e3b2028903010547522103089dc10c7ac6db54f91329af617333db"
         "388cead0c231f723379d1b99030b02dc21023add904f3d6dcf59ddb906b0dee2"
         "3529b7ffb9ed50e5e86151926860221f0e7352ae2206023add904f3d6dcf59dd"
         "b906b0dee23529b7ffb9ed50e5e86151926860221f0e7310d90c6a4f00000080"
         "0000008003000080220603089dc10c7ac6db54f91329af617333db388cead0c2"
         "31f723379d1b99030b02dc10d90c6a4f00000080000000800200008000220203"
         "a9a4c37f5996d3aa25dbac6b570af0650394492942460b354753ed9eeca58771"
         "10d90c6a4f000000800000008004000080002202027f6399757d2eff55a136ad"
         "02c684b1838b6556e5f1b6b34282a94b6b5005109610d90c6a4f000000800000"
         "00800500008000");

      //setup feed
      auto feed = std::make_shared<ResolverUtils::TestResolverFeed>();
      for (unsigned i=0; i<pubKeys.size(); i++) {
         feed->setBip32PathForPubkey(pubKeys[i], BIP32_AssetPath(
            pubKeys[i],
            {0x80000000, 0x80000000, i ^ 0x80000000},
            masterFingerprint, nullptr));

         auto hash = BtcUtils::getHash160(pubKeys[i]);
         feed->addValPair(hash, pubKeys[i]);
      }

      {
         //p2sh multisig input
         auto msScript = READHEX("5221029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f2102dab61ff49a14db6a7d02b0cd1fbb78fc4b18312b5b4e54dae4dba2fbfef536d752ae");
         auto hash = BtcUtils::getHash160(msScript);
         feed->addValPair(hash, msScript);
      }

      {
         //p2sh-p2wsh multisig input
         auto msScript = READHEX("522103089dc10c7ac6db54f91329af617333db388cead0c231f723379d1b99030b02dc21023add904f3d6dcf59ddb906b0dee23529b7ffb9ed50e5e86151926860221f0e7352ae");
         auto hash256 = BtcUtils::getSha256(msScript);
         feed->addValPair(hash256, msScript);

         auto p2wshScript = BtcUtils::getP2WSHOutputScript(hash256);
         auto hash160 = BtcUtils::getHash160(p2wshScript);
         feed->addValPair(hash160, p2wshScript);
      }

      //set supporting data
      signer.populateUtxo(utxo1_1);
      signer.addSupportingTx(supportingTx2);

      //resolve
      signer.setFeed(feed);
      signer.resolvePublicData();
      auto psbt = signer.toPSBT();
      EXPECT_EQ(psbt, resolvedPSBT);

      auto signer2 = Signer::fromPSBT(resolvedPSBT);
      EXPECT_EQ(resolvedPSBT, signer2.toPSBT());

      Signer signer3;
      signer3.deserializeState(signer.serializeState());
      EXPECT_EQ(resolvedPSBT, signer3.toPSBT());
   }

   //sign first half
   BinaryData psbtHalf1;
   {
      auto signer = createSigner();

      psbtHalf1 = READHEX(
         "70736274ff01009a020000000258e87a21b56daf0c23be8e7070456c336f7cba"
         "a5c8757924f545887bb2abdd750000000000ffffffff838d0427d0ec650a68aa"
         "46bb0b098aea4422c071b2ca78352a077959d07cea1d0100000000ffffffff02"
         "70aaf00800000000160014d85c2b71d0060b09c9886aeb815e50991dda124d00"
         "e1f5050000000016001400aea9a2e5f0f876a588df5546e8742d1d87008f0000"
         "0000000100bb0200000001aad73931018bd25f84ae400b68848be09db706eac2"
         "ac18298babee71ab656f8b0000000048473044022058f6fc7c6a33e1b31548d4"
         "81c826c015bd30135aad42cd67790dab66d2ad243b02204a1ced2604c6735b63"
         "93e5b41691dd78b00f0c5942fb9f751856faa938157dba01feffffff0280f0fa"
         "020000000017a9140fb9463421696b82c833af241c78c17ddbde493487d0f20a"
         "270100000017a91429ca74f8a08f81999428185c97b5d852e4063f6187650000"
         "002202029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1"
         "ab96e07f473044022074018ad4180097b873323c0015720b3684cc8123891048"
         "e7dbcd9b55ad679c99022073d369b740e3eb53dcefa33823c8070514ca55a7dd"
         "9544f157c167913261118c01010304010000000104475221029583bf39ae0a60"
         "9747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f2102dab61ff49a"
         "14db6a7d02b0cd1fbb78fc4b18312b5b4e54dae4dba2fbfef536d752ae220602"
         "9583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f"
         "10d90c6a4f000000800000008000000080220602dab61ff49a14db6a7d02b0cd"
         "1fbb78fc4b18312b5b4e54dae4dba2fbfef536d710d90c6a4f00000080000000"
         "80010000800001012000c2eb0b0000000017a914b7f5faf40e3d40a5a459b1db"
         "3535f2b72fa921e887220203089dc10c7ac6db54f91329af617333db388cead0"
         "c231f723379d1b99030b02dc473044022062eb7a556107a7c73f45ac4ab5a1dd"
         "df6f7075fb1275969a7f383efff784bcb202200c05dbb7470dbf2f08557dd356"
         "c7325c1ed30913e996cd3840945db12228da5f01010304010000000104220020"
         "8c2353173743b595dfb4a07b72ba8e42e3797da74e87fe7d9d7497e3b2028903"
         "010547522103089dc10c7ac6db54f91329af617333db388cead0c231f723379d"
         "1b99030b02dc21023add904f3d6dcf59ddb906b0dee23529b7ffb9ed50e5e861"
         "51926860221f0e7352ae2206023add904f3d6dcf59ddb906b0dee23529b7ffb9"
         "ed50e5e86151926860221f0e7310d90c6a4f0000008000000080030000802206"
         "03089dc10c7ac6db54f91329af617333db388cead0c231f723379d1b99030b02"
         "dc10d90c6a4f00000080000000800200008000220203a9a4c37f5996d3aa25db"
         "ac6b570af0650394492942460b354753ed9eeca5877110d90c6a4f0000008000"
         "00008004000080002202027f6399757d2eff55a136ad02c684b1838b6556e5f1"
         "b6b34282a94b6b5005109610d90c6a4f00000080000000800500008000");

      //setup feed
      auto feed = std::make_shared<ResolverUtils::TestResolverFeed>();
      for (unsigned i=0; i<pubKeys.size(); i++) {
         feed->setBip32PathForPubkey(pubKeys[i],
            BIP32_AssetPath(pubKeys[i],
               {0x80000000, 0x80000000, i ^ 0x80000000},
               masterFingerprint, nullptr));
         auto hash = BtcUtils::getHash160(pubKeys[i]);
         feed->addValPair(hash, pubKeys[i]);
      }

      feed->addPrivKey(privKeys[0], true);
      feed->addPrivKey(privKeys[2], true);

      {
         //p2sh multisig input
         auto msScript = READHEX("5221029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f2102dab61ff49a14db6a7d02b0cd1fbb78fc4b18312b5b4e54dae4dba2fbfef536d752ae");
         auto hash = BtcUtils::getHash160(msScript);
         feed->addValPair(hash, msScript);
      }

      {
         //p2sh-p2wsh multisig input
         auto msScript = READHEX("522103089dc10c7ac6db54f91329af617333db388cead0c231f723379d1b99030b02dc21023add904f3d6dcf59ddb906b0dee23529b7ffb9ed50e5e86151926860221f0e7352ae");
         auto hash256 = BtcUtils::getSha256(msScript);
         feed->addValPair(hash256, msScript);

         auto p2wshScript = BtcUtils::getP2WSHOutputScript(hash256);
         auto hash160 = BtcUtils::getHash160(p2wshScript);
         feed->addValPair(hash160, p2wshScript);
      }

      signer.populateUtxo(utxo1_1);
      signer.addSupportingTx(supportingTx2);

      //sign
      signer.setFeed(feed);
      signer.sign();
      auto psbt = signer.toPSBT();
      EXPECT_EQ(psbt, psbtHalf1);

      auto signer2 = Signer::fromPSBT(psbtHalf1);
      EXPECT_EQ(psbtHalf1, signer2.toPSBT());

      Signer signer3;
      signer3.deserializeState(signer.serializeState());
      EXPECT_EQ(psbtHalf1, signer3.toPSBT());
   }

   //signer other half
   BinaryData psbtHalf2;
   {
      auto signer = createSigner();
      psbtHalf2 = READHEX("70736274ff01009a020000000258e87a21b56daf0c23be8e7070456c336f7cbaa5c8757924f545887bb2abdd750000000000ffffffff838d0427d0ec650a68aa46bb0b098aea4422c071b2ca78352a077959d07cea1d0100000000ffffffff0270aaf00800000000160014d85c2b71d0060b09c9886aeb815e50991dda124d00e1f5050000000016001400aea9a2e5f0f876a588df5546e8742d1d87008f00000000000100bb0200000001aad73931018bd25f84ae400b68848be09db706eac2ac18298babee71ab656f8b0000000048473044022058f6fc7c6a33e1b31548d481c826c015bd30135aad42cd67790dab66d2ad243b02204a1ced2604c6735b6393e5b41691dd78b00f0c5942fb9f751856faa938157dba01feffffff0280f0fa020000000017a9140fb9463421696b82c833af241c78c17ddbde493487d0f20a270100000017a91429ca74f8a08f81999428185c97b5d852e4063f618765000000220202dab61ff49a14db6a7d02b0cd1fbb78fc4b18312b5b4e54dae4dba2fbfef536d7483045022100f61038b308dc1da865a34852746f015772934208c6d24454393cd99bdf2217770220056e675a675a6d0a02b85b14e5e29074d8a25a9b5760bea2816f661910a006ea01010304010000000104475221029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f2102dab61ff49a14db6a7d02b0cd1fbb78fc4b18312b5b4e54dae4dba2fbfef536d752ae2206029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f10d90c6a4f000000800000008000000080220602dab61ff49a14db6a7d02b0cd1fbb78fc4b18312b5b4e54dae4dba2fbfef536d710d90c6a4f0000008000000080010000800001012000c2eb0b0000000017a914b7f5faf40e3d40a5a459b1db3535f2b72fa921e8872202023add904f3d6dcf59ddb906b0dee23529b7ffb9ed50e5e86151926860221f0e73473044022065f45ba5998b59a27ffe1a7bed016af1f1f90d54b3aa8f7450aa5f56a25103bd02207f724703ad1edb96680b284b56d4ffcb88f7fb759eabbe08aa30f29b851383d2010103040100000001042200208c2353173743b595dfb4a07b72ba8e42e3797da74e87fe7d9d7497e3b2028903010547522103089dc10c7ac6db54f91329af617333db388cead0c231f723379d1b99030b02dc21023add904f3d6dcf59ddb906b0dee23529b7ffb9ed50e5e86151926860221f0e7352ae2206023add904f3d6dcf59ddb906b0dee23529b7ffb9ed50e5e86151926860221f0e7310d90c6a4f000000800000008003000080220603089dc10c7ac6db54f91329af617333db388cead0c231f723379d1b99030b02dc10d90c6a4f00000080000000800200008000220203a9a4c37f5996d3aa25dbac6b570af0650394492942460b354753ed9eeca5877110d90c6a4f000000800000008004000080002202027f6399757d2eff55a136ad02c684b1838b6556e5f1b6b34282a94b6b5005109610d90c6a4f00000080000000800500008000");

      //setup feed
      auto feed = std::make_shared<ResolverUtils::TestResolverFeed>();
      for (unsigned i=0; i<pubKeys.size(); i++) {
         feed->setBip32PathForPubkey(pubKeys[i], BIP32_AssetPath(
            pubKeys[i],
            {0x80000000, 0x80000000, i ^ 0x80000000},
            masterFingerprint, nullptr));

         auto hash = BtcUtils::getHash160(pubKeys[i]);
         feed->addValPair(hash, pubKeys[i]);
      }

      feed->addPrivKey(privKeys[1], true);
      feed->addPrivKey(privKeys[3], true);

      {
         //p2sh multisig input
         auto msScript = READHEX("5221029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f2102dab61ff49a14db6a7d02b0cd1fbb78fc4b18312b5b4e54dae4dba2fbfef536d752ae");
         auto hash = BtcUtils::getHash160(msScript);
         feed->addValPair(hash, msScript);
      }

      {
         //p2sh-p2wsh multisig input
         auto msScript = READHEX("522103089dc10c7ac6db54f91329af617333db388cead0c231f723379d1b99030b02dc21023add904f3d6dcf59ddb906b0dee23529b7ffb9ed50e5e86151926860221f0e7352ae");
         auto hash256 = BtcUtils::getSha256(msScript);
         feed->addValPair(hash256, msScript);

         auto p2wshScript = BtcUtils::getP2WSHOutputScript(hash256);
         auto hash160 = BtcUtils::getHash160(p2wshScript);
         feed->addValPair(hash160, p2wshScript);
      }

      signer.populateUtxo(utxo1_1);
      signer.addSupportingTx(supportingTx2);

      //sign
      signer.setFeed(feed);
      signer.sign();
      auto psbt = signer.toPSBT();
      EXPECT_EQ(psbt, psbtHalf2);

      auto signer2 = Signer::fromPSBT(psbtHalf2);
      EXPECT_EQ(psbtHalf2, signer2.toPSBT());

      Signer signer3;
      signer3.deserializeState(signer.serializeState());
      EXPECT_EQ(psbtHalf2, signer3.toPSBT());
   }

   //combine sigs & finalize inputs
   {
      auto psbtTestVal = READHEX("70736274ff01009a020000000258e87a21b56daf0c23be8e7070456c336f7cbaa5c8757924f545887bb2abdd750000000000ffffffff838d0427d0ec650a68aa46bb0b098aea4422c071b2ca78352a077959d07cea1d0100000000ffffffff0270aaf00800000000160014d85c2b71d0060b09c9886aeb815e50991dda124d00e1f5050000000016001400aea9a2e5f0f876a588df5546e8742d1d87008f00000000000100bb0200000001aad73931018bd25f84ae400b68848be09db706eac2ac18298babee71ab656f8b0000000048473044022058f6fc7c6a33e1b31548d481c826c015bd30135aad42cd67790dab66d2ad243b02204a1ced2604c6735b6393e5b41691dd78b00f0c5942fb9f751856faa938157dba01feffffff0280f0fa020000000017a9140fb9463421696b82c833af241c78c17ddbde493487d0f20a270100000017a91429ca74f8a08f81999428185c97b5d852e4063f6187650000000107da00473044022074018ad4180097b873323c0015720b3684cc8123891048e7dbcd9b55ad679c99022073d369b740e3eb53dcefa33823c8070514ca55a7dd9544f157c167913261118c01483045022100f61038b308dc1da865a34852746f015772934208c6d24454393cd99bdf2217770220056e675a675a6d0a02b85b14e5e29074d8a25a9b5760bea2816f661910a006ea01475221029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f2102dab61ff49a14db6a7d02b0cd1fbb78fc4b18312b5b4e54dae4dba2fbfef536d752ae0001012000c2eb0b0000000017a914b7f5faf40e3d40a5a459b1db3535f2b72fa921e8870107232200208c2353173743b595dfb4a07b72ba8e42e3797da74e87fe7d9d7497e3b20289030108da0400473044022062eb7a556107a7c73f45ac4ab5a1dddf6f7075fb1275969a7f383efff784bcb202200c05dbb7470dbf2f08557dd356c7325c1ed30913e996cd3840945db12228da5f01473044022065f45ba5998b59a27ffe1a7bed016af1f1f90d54b3aa8f7450aa5f56a25103bd02207f724703ad1edb96680b284b56d4ffcb88f7fb759eabbe08aa30f29b851383d20147522103089dc10c7ac6db54f91329af617333db388cead0c231f723379d1b99030b02dc21023add904f3d6dcf59ddb906b0dee23529b7ffb9ed50e5e86151926860221f0e7352ae00220203a9a4c37f5996d3aa25dbac6b570af0650394492942460b354753ed9eeca5877110d90c6a4f000000800000008004000080002202027f6399757d2eff55a136ad02c684b1838b6556e5f1b6b34282a94b6b5005109610d90c6a4f00000080000000800500008000");
      auto signer = Signer::fromPSBT(psbtHalf1);
      auto signer2 = Signer::fromPSBT(psbtHalf2);

      signer.merge(signer2);
      auto psbt = signer.toPSBT();
      EXPECT_EQ(psbt, psbtTestVal);

      auto signer3 = Signer::fromPSBT(psbtTestVal);
      EXPECT_EQ(psbtTestVal, signer3.toPSBT());

      Signer signer4;
      signer4.deserializeState(signer.serializeState());
      EXPECT_EQ(psbtTestVal, signer4.toPSBT());

      //sign with wallet
      {
         auto signer5 = Signer::fromPSBT(resolvedPSBT);
         auto wltFeed = std::make_shared<ResolverFeed_AssetWalletSingle>(wallet);
         signer5.setFeed(wltFeed);

         auto lock = wallet->lockDecryptedContainer({});
         signer5.sign();
         EXPECT_EQ(signer5.toPSBT(), psbtTestVal);
      }
   }
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(ExtrasTest, PSBT_OutputScripts)
{
   //change outputs as Bitcoin Core's walletprocesspsbt fills them:
   //P2SH-P2WPKH with its redeem script, P2WSH with its witness script
   auto redeemScript = BtcUtils::getP2WPKHOutputScript(
      READHEX("2222222222222222222222222222222222222222"));
   auto witnessScript = BtcUtils::getP2PKHScript(
      READHEX("3333333333333333333333333333333333333333"));

   std::vector<std::pair<std::shared_ptr<ScriptRecipient>, BinaryData>> cases;
   cases.emplace_back(std::make_shared<Recipient_P2SH>(
      BtcUtils::getHash160(redeemScript), 1000), redeemScript);
   cases.emplace_back(std::make_shared<Recipient_P2WSH>(
      BtcUtils::getSha256(witnessScript), 2000), witnessScript);

   uint8_t keyType = 0x00; //PSBT_OUT_REDEEM_SCRIPT
   for (auto& testCase : cases) {
      TxOut txout(testCase.first->getSerializedScript().getRef());

      BinaryWriter bw;
      bw.put_uint8_t(1); //key length
      bw.put_uint8_t(keyType);
      bw.put_var_int(testCase.second.getSize());
      bw.put_BinaryData(testCase.second);
      bw.put_uint8_t(0); //end of the output map

      BinaryRefReader brr(bw.getDataRef());
      std::shared_ptr<ScriptRecipient> recipient;
      EXPECT_NO_THROW(recipient = ScriptRecipient::fromPSBT(brr, txout));
      ASSERT_NE(recipient, nullptr);
      EXPECT_EQ(recipient->getSerializedScript(),
         testCase.first->getSerializedScript());
      EXPECT_EQ(brr.getSizeRemaining(), 0U);

      //carried over
      BinaryWriter bwOut;
      recipient->toPSBT(bwOut);
      EXPECT_EQ(bwOut.getData(), bw.getData());

      keyType = 0x01; //PSBT_OUT_WITNESS_SCRIPT
   }
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(ExtrasTest, PSBT_MultisigMorePartialSigsThanM)
{
   std::vector<BinaryData> pubkeys {
      READHEX("029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f"),
      READHEX("02dab61ff49a14db6a7d02b0cd1fbb78fc4b18312b5b4e54dae4dba2fbfef536d7"),
      READHEX("03089dc10c7ac6db54f91329af617333db388cead0c231f723379d1b99030b02dc")
   };

   //1-of-3 multisig paid to as P2WSH
   BinaryWriter bwMs;
   bwMs.put_uint8_t(0x51); //OP_1
   for (const auto& pubkey : pubkeys) {
      bwMs.put_uint8_t(33);
      bwMs.put_BinaryData(pubkey);
   }
   bwMs.put_uint8_t(0x53); //OP_3
   bwMs.put_uint8_t(OP_CHECKMULTISIG);
   auto msScript = bwMs.getData();
   auto scriptHash = BtcUtils::getSha256(msScript);
   auto p2wshScript = BtcUtils::getP2WSHOutputScript(scriptHash);

   BinaryData txHash;
   txHash.resize(32);
   memset(txHash.getPtr(), 0xaa, 32);
   UTXO utxo(100000000, UINT32_MAX, UINT16_MAX, 0, txHash, p2wshScript);

   Signer signer;
   signer.addSpender(std::make_shared<ScriptSpender>(utxo));
   signer.addRecipient(std::make_shared<Recipient_P2WPKH>(
      READHEX("d85c2b71d0060b09c9886aeb815e50991dda124d"), 99990000));

   auto feed = std::make_shared<ResolverFeed_SpenderResolutionChecks>();
   feed->hashMap.emplace(scriptHash, msScript);
   signer.setFeed(feed);
   signer.resolvePublicData();
   ASSERT_TRUE(signer.isResolved());
   ASSERT_FALSE(signer.isSigned());

   //resolved PSBT ends with the input map's 0 then the output map's 0
   auto psbt = signer.toPSBT();
   ASSERT_EQ(psbt.getSliceRef(psbt.getSize() - 2, 2), READHEX("0000"));

   //add a partial sig for each of the 3 keys to the input map
   auto sigBd = READHEX("3044022074018ad4180097b873323c0015720b3684cc8123891048e7dbcd9b55ad679c99022073d369b740e3eb53dcefa33823c8070514ca55a7dd9544f157c167913261118c01");
   BinaryWriter bw;
   bw.put_BinaryDataRef(psbt.getSliceRef(0, psbt.getSize() - 2));
   for (const auto& pubkey : pubkeys) {
      bw.put_var_int(pubkey.getSize() + 1);
      bw.put_uint8_t(0x02); //PSBT_IN_PARTIAL_SIG
      bw.put_BinaryData(pubkey);
      bw.put_var_int(sigBd.getSize());
      bw.put_BinaryData(sigBd);
   }
   bw.put_uint8_t(0); //end of the input map
   bw.put_uint8_t(0); //end of the output map

   try {
      auto signer2 = Signer::fromPSBT(bw.getDataRef());
      EXPECT_TRUE(signer2.isSigned());
   } catch (const std::exception& e) {
      FAIL() << "fromPSBT threw: " << e.what();
   }
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(ExtrasTest, PSBT_GlobalProprietaryRoundTrip)
{
   //unsigned PSBT from the ExtrasTest.PSBT vectors
   auto psbt = READHEX(
      "70736274ff01009a020000000258e87a21b56daf0c23be8e7070456c336f7cba"
      "a5c8757924f545887bb2abdd750000000000ffffffff838d0427d0ec650a68aa"
      "46bb0b098aea4422c071b2ca78352a077959d07cea1d0100000000ffffffff02"
      "70aaf00800000000160014d85c2b71d0060b09c9886aeb815e50991dda124d00"
      "e1f5050000000016001400aea9a2e5f0f876a588df5546e8742d1d87008f0000"
      "00000000000000");

   //magic (5 bytes) + unsigned tx record (3 + 154): the global separator is next
   ASSERT_EQ(psbt.getSize(), 167U);
   ASSERT_EQ(psbt[162], 0x00);

   //global proprietary record: key fc01, value aa
   BinaryWriter bw;
   bw.put_BinaryDataRef(psbt.getSliceRef(0, 162));
   bw.put_BinaryData(READHEX("02fc0101aa"));
   bw.put_BinaryDataRef(psbt.getSliceRef(162, psbt.getSize() - 162));

   auto signer = Signer::fromPSBT(bw.getDataRef());
   EXPECT_EQ(signer.toPSBT(), bw.getData());
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(ExtrasTest, PSBT_OutputBip32_UncompressedKey)
{
   Recipient_P2WPKH rec(READHEX("1111111111111111111111111111111111111111"), 1000);
   TxOut txout(rec.getSerializedScript().getRef());
   auto pubkey = READHEX("04" + std::string(128, '1'));

   BinaryWriter bw;
   bw.put_uint8_t(66);   //key length: type + 65 byte pubkey
   bw.put_uint8_t(0x02); //PSBT_OUT_BIP32_DERIVATION
   bw.put_BinaryData(pubkey);
   bw.put_var_int(8);    //fingerprint + 1 step
   bw.put_uint32_t(0x01020304);
   bw.put_uint32_t(0x80000000);
   bw.put_uint8_t(0);    //end of the output map

   BinaryRefReader brr(bw.getDataRef());
   auto recipient = ScriptRecipient::fromPSBT(brr, txout);
   BinaryWriter bwOut;
   recipient->toPSBT(bwOut);
   EXPECT_EQ(bwOut.getData(), bw.getData());
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(ExtrasTest, PSBT_InputBip32_UncompressedKey)
{
   auto pubkey = READHEX(
      "04ae1a62fe09c5f51b13905f07f06b99a2f7159b2225f374cd378d71302fa28414"
      "e7aab37397f554a7df5f142c21c1b7303b8a0626f1baded5c72a704f7e6cd84c");

   //1-of-1 multisig with an uncompressed key, paid to as P2WSH so that
   //the PSBT carries the utxo
   BinaryWriter bwMs;
   bwMs.put_uint8_t(0x51); //OP_1
   bwMs.put_uint8_t(65);
   bwMs.put_BinaryData(pubkey);
   bwMs.put_uint8_t(0x51); //OP_1
   bwMs.put_uint8_t(OP_CHECKMULTISIG);
   auto msScript = bwMs.getData();
   auto scriptHash = BtcUtils::getSha256(msScript);
   auto p2wshScript = BtcUtils::getP2WSHOutputScript(scriptHash);

   BinaryData txHash;
   txHash.resize(32);
   memset(txHash.getPtr(), 0xaa, 32);
   UTXO utxo(100000000, UINT32_MAX, UINT16_MAX, 0, txHash, p2wshScript);

   Signer signer;
   signer.addSpender(std::make_shared<ScriptSpender>(utxo));
   signer.addRecipient(std::make_shared<Recipient_P2WPKH>(
      READHEX("d85c2b71d0060b09c9886aeb815e50991dda124d"), 99990000));

   auto feed = std::make_shared<ResolverFeed_SpenderResolutionChecks>();
   feed->hashMap.emplace(scriptHash, msScript);
   signer.setFeed(feed);
   signer.resolvePublicData();
   ASSERT_TRUE(signer.isResolved());

   //resolved PSBT ends with the input map's 0 then the output map's 0
   auto psbt = signer.toPSBT();
   ASSERT_EQ(psbt.getSliceRef(psbt.getSize() - 2, 2), READHEX("0000"));

   //add a bip32 derivation for the uncompressed key to the input map
   BinaryWriter bw;
   bw.put_BinaryDataRef(psbt.getSliceRef(0, psbt.getSize() - 2));
   bw.put_var_int(66);   //key length: type + 65 byte pubkey
   bw.put_uint8_t(0x06); //PSBT_IN_BIP32_DERIVATION
   bw.put_BinaryData(pubkey);
   bw.put_var_int(8);    //fingerprint + 1 step
   bw.put_uint32_t(0x01020304);
   bw.put_uint32_t(0x80000000);
   bw.put_uint8_t(0);    //end of the input map
   bw.put_uint8_t(0);    //end of the output map

   auto signer2 = Signer::fromPSBT(bw.getDataRef());
   EXPECT_EQ(signer2.toPSBT(), bw.getData());
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(ExtrasTest, PSBT_OutputMustMatchTxOut)
{
   auto makeTxOut = [](uint64_t value, const BinaryData& script)->BinaryData
   {
      BinaryWriter bw;
      bw.put_uint64_t(value);
      bw.put_var_int(script.getSize());
      bw.put_BinaryData(script);
      return bw.getData();
   };

   auto fromPSBT = [](const BinaryData& rawTxOut)
   {
      TxOut txout(rawTxOut.getRef());
      auto emptyMap = READHEX("00");
      BinaryRefReader brr(emptyMap.getRef());
      return ScriptRecipient::fromPSBT(brr, txout);
   };

   //OP_RETURN with a single push and no value round trips
   {
      auto rawTxOut = makeTxOut(0, READHEX("6a02aaaa"));
      std::shared_ptr<ScriptRecipient> recipient;
      EXPECT_NO_THROW(recipient = fromPSBT(rawTxOut));
      ASSERT_NE(recipient, nullptr);
      EXPECT_EQ(recipient->getSerializedScript(), rawTxOut);
   }

   //OP_RETURN with a second push
   EXPECT_THROW(fromPSBT(makeTxOut(0, READHEX("6a02aaaa02bbbb"))),
      ScriptRecipientException);

   //OP_RETURN carrying a value
   EXPECT_THROW(fromPSBT(makeTxOut(1000, READHEX("6a02aaaa"))),
      ScriptRecipientException);

   //p2pkh sized and prefixed, but not ending in OP_EQUALVERIFY OP_CHECKSIG
   EXPECT_THROW(fromPSBT(makeTxOut(1000, READHEX(
      "76a914111111111111111111111111111111111111111187ad"))),
      ScriptRecipientException);

   //p2sh sized and prefixed, but not ending in OP_EQUAL
   EXPECT_THROW(fromPSBT(makeTxOut(1000, READHEX(
      "a914111111111111111111111111111111111111111188"))),
      ScriptRecipientException);

   //the standard ones still round trip
   for (const auto& script : {
      READHEX("76a914111111111111111111111111111111111111111188ac"),
      READHEX("a914111111111111111111111111111111111111111187"),
      READHEX("00141111111111111111111111111111111111111111"),
      READHEX("0020111111111111111111111111111111111111111111111111111111111111"
         "1111")})
   {
      auto rawTxOut = makeTxOut(1000, script);
      std::shared_ptr<ScriptRecipient> recipient;
      EXPECT_NO_THROW(recipient = fromPSBT(rawTxOut));
      ASSERT_NE(recipient, nullptr);
      EXPECT_EQ(recipient->getSerializedScript(), rawTxOut);
   }
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(ExtrasTest, PSBT_DuplicateKey)
{
   //two entries with the same key in one map
   {
      auto map = READHEX("0100" "0101" "0100" "0102" "00");
      BinaryRefReader brr(map.getRef());
      EXPECT_THROW(PSBT::getPSBTDataPairs(brr), PSBT::DeserError);
   }

   //same values under different keys are fine
   {
      auto map = READHEX("0100" "0101" "0101" "0101" "00");
      BinaryRefReader brr(map.getRef());
      std::map<BinaryDataRef, BinaryDataRef> pairs;
      EXPECT_NO_THROW(pairs = PSBT::getPSBTDataPairs(brr));
      EXPECT_EQ(pairs.size(), 2U);
      EXPECT_EQ(brr.getSizeRemaining(), 0U);
   }

   //a global map with the unsigned tx twice
   {
      BinaryData txHash;
      txHash.resize(32);
      memset(txHash.getPtr(), 0xaa, 32);
      auto p2wpkh = BtcUtils::getP2WPKHOutputScript(
         READHEX("1111111111111111111111111111111111111111"));
      UTXO utxo(100000000, UINT32_MAX, UINT16_MAX, 0, txHash, p2wpkh);

      Signer signer;
      signer.addSpender(std::make_shared<ScriptSpender>(utxo));
      signer.addRecipient(std::make_shared<Recipient_P2WPKH>(
         READHEX("d85c2b71d0060b09c9886aeb815e50991dda124d"), 1000));
      auto psbt = signer.toPSBT();
      EXPECT_NO_THROW(Signer::fromPSBT(psbt));

      //magic (5) | key len (1) | type (1) | the unsigned tx entry...
      BinaryRefReader brr(psbt.getRef());
      brr.advance(5);
      auto keyLen = brr.get_var_int();
      brr.advance(keyLen);
      auto valLen = brr.get_var_int();
      brr.advance(valLen);
      auto entryEnd = brr.getPosition();

      BinaryWriter bw;
      bw.put_BinaryDataRef(psbt.getSliceRef(0, entryEnd));
      bw.put_BinaryDataRef(psbt.getSliceRef(5, entryEnd - 5));
      bw.put_BinaryDataRef(psbt.getSliceRef(entryEnd,
         psbt.getSize() - entryEnd));
      EXPECT_THROW(Signer::fromPSBT(bw.getDataRef()), PSBT::DeserError);
   }
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(ExtrasTest, PSBT_Bip32PathMustMatchPubkey)
{
   auto b58seed = SecureBinaryData::fromString(
      "tprv8ZgxMBicQKsPd9TeAdPADNnSyH9SSUUbTVeFszDE23Ki6TBB5nCefAdHkK8Fm3qMQR6sHwA56zqRmKmxnHk37JkiFzvncDqoKmPWubu7hDF");

   Wallets::IO::CreateWalletParams params{
      homedir_,
      Passphrase::SetNew{1ms, 0, {}},
      Passphrase::SetNew{1ms, 0, {}},
      nullptr, 0
   };
   auto wallet = Wallets::AssetWallet_Single::createFromSeed(
      Seeds::ClearTextSeed_BIP32::fromBase58(b58seed),
      params);

   BIP32_Node node;
   node.initFromBase58(b58seed);
   auto masterFingerprint = node.getThisFingerprint();
   node.derivePrivate(0x80000000);
   node.derivePrivate(0x80000000);

   // 0'/0'/0' and 0'/0'/1'
   std::vector<SecureBinaryData> privKeys;
   std::vector<BinaryData> pubKeys;
   for (unsigned i=0; i<2; i++) {
      auto nodeCopy = node;
      nodeCopy.derivePrivate(i ^ 0x80000000);
      privKeys.emplace_back(nodeCopy.movePrivateKey());
      pubKeys.emplace_back(
         Cryptography::ECDSA::computePublicKey(privKeys.back(), true));
   }

   auto lock = wallet->lockDecryptedContainer({});

   //the path leads to the pubkey
   {
      auto feed = std::make_shared<ResolverFeed_AssetWalletSingle>(wallet);
      feed->setBip32PathForPubkey(pubKeys[0], BIP32_AssetPath(
         pubKeys[0], {0x80000000, 0x80000000, 0x80000000},
         masterFingerprint, nullptr));
      EXPECT_EQ(feed->getPrivKeyForPubkey(pubKeys[0]), privKeys[0]);
   }

   //the path leads to another key of the wallet: that key is not used,
   //the pubkey is looked up instead, and this wallet doesn't carry it
   {
      auto feed = std::make_shared<ResolverFeed_AssetWalletSingle>(wallet);
      feed->setBip32PathForPubkey(pubKeys[0], BIP32_AssetPath(
         pubKeys[0], {0x80000000, 0x80000000, 0x80000001},
         masterFingerprint, nullptr));
      EXPECT_THROW(feed->getPrivKeyForPubkey(pubKeys[0]), NoAssetException);

      //asking again gives the same result
      EXPECT_THROW(feed->getPrivKeyForPubkey(pubKeys[0]), NoAssetException);
   }
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(ExtrasTest, PSBT_SingleSigDerivation)
{
   /*
   The input of a single sig script only has the hash of the key, the key
   itself is in the derivation record or in the one for the partial sig.
   */
   auto privKey = SecureBinaryData(READHEX(
      "0101010101010101010101010101010101010101010101010101010101010101"));
   auto pubkey = Cryptography::ECDSA::computePublicKey(privKey, true);
   auto keyHash = BtcUtils::getHash160(pubkey);
   auto p2wpkhScript = BtcUtils::getP2WPKHOutputScript(keyHash);
   auto nestedHash = BtcUtils::getHash160(p2wpkhScript);

   for (const auto& script : {BtcUtils::getP2PKHScript(keyHash),
      p2wpkhScript, BtcUtils::getP2SHScript(nestedHash)}) {
      auto feed = std::make_shared<ResolverUtils::TestResolverFeed>();
      feed->addPrivKey(privKey, true);
      feed->addValPair(nestedHash, p2wpkhScript);

      //supporting tx, one output to the script
      BinaryWriter bwTx;
      bwTx.put_uint32_t(1);
      bwTx.put_var_int(1);
      bwTx.put_BinaryData(READHEX(std::string(64, '1')));
      bwTx.put_uint32_t(0);
      bwTx.put_var_int(0);
      bwTx.put_uint32_t(UINT32_MAX);
      bwTx.put_var_int(1);
      bwTx.put_uint64_t(100000000);
      bwTx.put_var_int(script.getSize());
      bwTx.put_BinaryData(script);
      bwTx.put_uint32_t(0);
      auto supportingTx = bwTx.getData();

      UTXO utxo(100000000, UINT32_MAX, UINT16_MAX, 0,
         BtcUtils::getHash256(supportingTx), script);
      Signer signer;
      signer.addSpender(std::make_shared<ScriptSpender>(utxo));
      signer.addRecipient(std::make_shared<Recipient_P2WPKH>(
         READHEX("d85c2b71d0060b09c9886aeb815e50991dda124d"), 99990000));
      signer.addSupportingTx(supportingTx.getRef());

      //the PSBT ends with the 0 of the input map and that of the output map
      signer.setFeed(feed);
      signer.resolvePublicData();
      auto psbt = signer.toPSBT();
      ASSERT_EQ(psbt.getSliceRef(psbt.getSize() - 2, 2), READHEX("0000"));

      auto withRecord = [&psbt, &pubkey](uint8_t type, const BinaryData& val)
      {
         BinaryWriter bw;
         bw.put_BinaryDataRef(psbt.getSliceRef(0, psbt.getSize() - 2));
         bw.put_var_int(pubkey.getSize() + 1);
         bw.put_uint8_t(type);
         bw.put_BinaryData(pubkey);
         bw.put_var_int(val.getSize());
         bw.put_BinaryData(val);
         bw.put_uint8_t(0);
         bw.put_uint8_t(0);
         return bw.getData();
      };

      //PSBT_IN_BIP32_DERIVATION, fingerprint and m/0/5: it loads, its own
      //PSBT loads too, and it signs
      auto derivPsbt = withRecord(
         0x06, READHEX("d90c6a4f0000000005000000"));
      auto loaded = Signer::fromPSBT(derivPsbt);
      EXPECT_FALSE(loaded.isSigned());
      auto reloaded = Signer::fromPSBT(loaded.toPSBT());
      reloaded.setFeed(feed);
      reloaded.sign();
      ASSERT_TRUE(reloaded.isSigned());
      EXPECT_TRUE(reloaded.verify());

      //PSBT_IN_PARTIAL_SIG
      auto sig = READHEX("3044022074018ad4180097b873323c0015720b3684cc8123891048e7dbcd9b55ad679c99022073d369b740e3eb53dcefa33823c8070514ca55a7dd9544f157c167913261118c01");
      auto sigSigner = Signer::fromPSBT(withRecord(0x02, sig));
      EXPECT_TRUE(sigSigner.isSigned());

      //a derivation for a key that isn't in the script is still refused
      auto otherKey = SecureBinaryData(READHEX(
         "0202020202020202020202020202020202020202020202020202020202020202"));
      auto otherPubkey = Cryptography::ECDSA::computePublicKey(otherKey, true);
      auto otherPsbt = derivPsbt;
      auto pos = otherPsbt.find(pubkey, derivPsbt.getSize() - 60);
      ASSERT_NE(pos, -1);
      memcpy(otherPsbt.getPtr() + pos, otherPubkey.getPtr(), 33);
      EXPECT_THROW(Signer::fromPSBT(otherPsbt), PSBT::DeserError);
   }
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(ExtrasTest, SerializeState_SupportingTxs)
{
   //the 2 txs the inputs of the BIP174 test vector spend from
   auto supportingTx1 = READHEX("0200000000010158e87a21b56daf0c23be8e7070456c336f7cbaa5c8757924f545887bb2abdd7501000000171600145f275f436b09a8cc9a2eb2a2f528485c68a56323feffffff02d8231f1b0100000017a914aed962d6654f9a2b36608eb9d64d2b260db4f1118700c2eb0b0000000017a914b7f5faf40e3d40a5a459b1db3535f2b72fa921e88702483045022100a22edcc6e5bc511af4cc4ae0de0fcd75c7e04d8c1c3a8aa9d820ed4b967384ec02200642963597b9b1bc22c75e9f3e117284a962188bf5e8a74c895089046a20ad770121035509a48eb623e10aace8bfd0212fdb8a8e5af3c94b0b133b95e114cab89e4f7965000000");
   auto supportingTx2 = READHEX("0200000001aad73931018bd25f84ae400b68848be09db706eac2ac18298babee71ab656f8b0000000048473044022058f6fc7c6a33e1b31548d481c826c015bd30135aad42cd67790dab66d2ad243b02204a1ced2604c6735b6393e5b41691dd78b00f0c5942fb9f751856faa938157dba01feffffff0280f0fa020000000017a9140fb9463421696b82c833af241c78c17ddbde493487d0f20a270100000017a91429ca74f8a08f81999428185c97b5d852e4063f618765000000");
   Tx tx1(supportingTx1);
   Tx tx2(supportingTx2);

   auto getUtxo = [](const Tx& tx, unsigned index)->UTXO
   {
      auto txOut = tx.getTxOutCopy(index);
      return UTXO(txOut.getAmount(), UINT16_MAX, UINT16_MAX, index,
         tx.getThisHash(), txOut.getScript());
   };

   //2 spenders, each from a different supporting tx
   Signer signer;
   signer.setVersion(2);
   signer.addSpender(std::make_shared<ScriptSpender>(getUtxo(tx2, 0)));
   signer.addSpender(std::make_shared<ScriptSpender>(getUtxo(tx1, 1)));
   signer.addRecipient(std::make_shared<Recipient_P2WPKH>(
      READHEX("d85c2b71d0060b09c9886aeb815e50991dda124d"), 149990000));
   signer.addRecipient(std::make_shared<Recipient_P2WPKH>(
      READHEX("00aea9a2e5f0f876a588df5546e8742d1d87008f"), 100000000));
   signer.addSupportingTx(supportingTx1);
   signer.addSupportingTx(supportingTx2);

   auto checkSupportingTxs = [&](const Signer& theSigner)
   {
      EXPECT_EQ(theSigner.getTxInCount(), 2U);
      EXPECT_EQ(theSigner.getSupportingTx(tx1.getThisHash()).serialize(),
         supportingTx1);
      EXPECT_EQ(theSigner.getSupportingTx(tx2.getThisHash()).serialize(),
         supportingTx2);
   };

   //serializeState round trip
   {
      Signer signer2;
      signer2.deserializeState(signer.serializeState());
      checkSupportingTxs(signer2);
      EXPECT_EQ(signer2.toPSBT(), signer.toPSBT());
   }

   //TxSigCollect round trip (default USTX format)
   {
      auto ustx = signer.toString(SignerStringFormat::TxSigCollect_Modern);
      auto signer3 = Signer::fromString(ustx);
      EXPECT_EQ(signer3.deserializedFromType(),
         SignerStringFormat::TxSigCollect_Modern);
      checkSupportingTxs(signer3);
      EXPECT_EQ(signer3.toPSBT(), signer.toPSBT());
   }
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(ExtrasTest, BitcoinMessage)
{
   struct ResolverFeed_SignMessage : public ResolverFeed
   {
      std::map<BinaryData, BinaryData> addrToPubKey;
      std::map<BinaryData, SecureBinaryData> pubKeyToPrivKey;

      BinaryData getByVal(const BinaryData& val) override
      {
         return addrToPubKey[val];
      }

      const SecureBinaryData& getPrivKeyForPubkey(const BinaryData& key) override
      {
         return pubKeyToPrivKey[key];
      }

      void setBip32PathForPubkey(
         const BinaryData&, const BIP32_AssetPath&) override {}

      BIP32_AssetPath resolveBip32PathForPubkey(const BinaryData&) override
      {
         throw std::runtime_error("nope");
      }
   };

   std::string message{"abcd"};

   //randomized run
   {
      auto privkey = Cryptography::PRNG::generateRandomStrong(32);
      auto pubkey = Cryptography::ECDSA::computePublicKey(privkey, true);
      auto pubkeyCopy = pubkey;

      auto assetPubKey = std::make_shared<Assets::Asset_PublicKey>(pubkeyCopy);
      auto assetSingle = std::make_shared<Assets::AssetEntry_Single>(
         Wallets::AssetId(0, 0, -1), assetPubKey, nullptr);
      auto addr = std::make_shared<AddressEntry_P2WPKH>(assetSingle);

      auto resolver = std::make_shared<ResolverFeed_SignMessage>();
      resolver->addrToPubKey.emplace(addr->getHash(), pubkey);
      resolver->pubKeyToPrivKey.emplace(pubkey, privkey);

      auto msgBD = BinaryData::fromString(message);
      auto sig = Signing::signMessage(
         msgBD, addr->getPrefixedHash(), resolver);
      EXPECT_TRUE(Signing::verifyMessageSignature(
         msgBD, addr->getPrefixedHash(), sig));
   }

   //// check vs static sig
   {
      auto sig = std::string{"IFGmuRxItnOy/Dj26RhwJ1FrHo4gi2jB4JewKqIH0pRxIaiRVCKsyiML9nx34G5MCgfrRD6U21HmJguXBHgWNso="};
      auto privkey = READHEX("e805a7c5b46d4d8458c35a75edbed01b0ed9552761278053f56bf6afad07e1f0");
      auto privkeyB58 = std::string{"cVMiqxWqJpPL1bUnHafgr3XhuTkgZeTjWxmL1csYcaPdA8y1nxhB"};

      auto privKeyDecode = BtcUtils::decodePrivKeyBase58(privkeyB58);
      ASSERT_EQ(privKeyDecode, privkey);

      auto pubkey = Cryptography::ECDSA::computePublicKey(privKeyDecode, true);
      auto pubkeyCopy = pubkey;

      auto assetPubKey = std::make_shared<Assets::Asset_PublicKey>(pubkeyCopy);
      auto assetSingle = std::make_shared<Assets::AssetEntry_Single>(
         Wallets::AssetId::getRootAssetId(), assetPubKey, nullptr);
      auto addr = std::make_shared<AddressEntry_P2WPKH>(assetSingle);

      auto resolver = std::make_shared<ResolverFeed_SignMessage>();
      resolver->addrToPubKey.emplace(addr->getHash(), pubkey);
      resolver->pubKeyToPrivKey.emplace(pubkey, privKeyDecode);

      auto msgBD = BinaryData::fromString(message);
      auto sigCompute = Signing::signMessage(
         msgBD, addr->getPrefixedHash(), resolver);
      auto sigDecode = BtcUtils::base64_decode(sig);
      auto sigDecodeBD = BinaryData::fromString(BtcUtils::base64_decode(sig));

      EXPECT_EQ(sigCompute, sigDecodeBD);
      EXPECT_TRUE(Signing::verifyMessageSignature(
         msgBD, addr->getPrefixedHash(), sigDecodeBD));
   }
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(ExtrasTest, LegacySigner_SkippedSpenderKeepsInputIndex)
{
   auto sig = READHEX("3006020101020101");

   //legacy signer state: 12 bytes (version, locktime, flags), not segwit,
   //2 spenders: the first one fails to deserialize, the second one carries
   //a sig in its serialized script
   BinaryWriter spender2;
   spender2.put_uint8_t(0);    //flags
   spender2.put_uint8_t(0);    //sighash type
   spender2.put_uint32_t(0);   //sequence
   spender2.put_uint8_t(0x06); //PREFIX_OUTPOINT
   spender2.put_var_int(36);
   spender2.put_BinaryData(READHEX(std::string(72, '0')));
   spender2.put_uint64_t(0);   //value
   spender2.put_uint8_t(0x01); //SERIALIZED_SCRIPT_PREFIX
   spender2.put_var_int(sig.getSize() + 1);
   spender2.put_uint8_t(sig.getSize());
   spender2.put_BinaryData(sig);

   BinaryWriter state;
   state.put_BinaryData(READHEX(std::string(24, '0')));
   state.put_uint8_t(0);       //not segwit
   state.put_var_int(2);
   state.put_var_int(1);
   state.put_uint8_t(0);       //too short, fails to deserialize
   state.put_var_int(spender2.getSize());
   state.put_BinaryData(spender2.getData());

   BinaryWriter ext;
   ext.put_uint8_t(0x30);      //USTX_EXT_SIGNERSTATE
   ext.put_var_int(state.getSize());
   ext.put_BinaryData(state.getData());

   auto legacySigner = LegacySigner::Signer::deserExtState(ext.getDataRef());
   auto sigs = legacySigner.getSigs();
   ASSERT_EQ(sigs.size(), 1U);
   EXPECT_EQ(sigs.begin()->first, 1U);
   EXPECT_EQ(sigs.begin()->second, sig);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(ExtrasTest, LegacyTxSigCollect_MultisigSigIndex)
{
   std::vector<BinaryData> pubkeys {
      READHEX("029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f"),
      READHEX("02dab61ff49a14db6a7d02b0cd1fbb78fc4b18312b5b4e54dae4dba2fbfef536d7"),
      READHEX("03089dc10c7ac6db54f91329af617333db388cead0c231f723379d1b99030b02dc")
   };

   //2-of-3 multisig, paid to as P2SH
   BinaryWriter bwMs;
   bwMs.put_uint8_t(0x52); //OP_2
   for (const auto& pubkey : pubkeys) {
      bwMs.put_uint8_t(33);
      bwMs.put_BinaryData(pubkey);
   }
   bwMs.put_uint8_t(0x53); //OP_3
   bwMs.put_uint8_t(OP_CHECKMULTISIG);
   auto msScript = bwMs.getData();
   auto scriptHash = BtcUtils::getHash160(msScript);
   auto p2shScript = BtcUtils::getP2SHScript(scriptHash);

   //supporting tx, one output to the multisig
   BinaryWriter bwTx;
   bwTx.put_uint32_t(1);
   bwTx.put_var_int(1);
   bwTx.put_BinaryData(READHEX(std::string(64, '0')));
   bwTx.put_uint32_t(0);
   bwTx.put_var_int(0);
   bwTx.put_uint32_t(UINT32_MAX);
   bwTx.put_var_int(1);
   bwTx.put_uint64_t(100000000);
   bwTx.put_var_int(p2shScript.getSize());
   bwTx.put_BinaryData(p2shScript);
   bwTx.put_uint32_t(0);
   auto supportingTx = bwTx.getData();
   auto txHash = BtcUtils::getHash256(supportingTx);

   //only the second key signs: the legacy format carries an empty sig for
   //the first and third keys
   auto sig1 = READHEX("3006020101020102");
   std::string ustx;
   {
      UTXO utxo(100000000, UINT32_MAX, UINT16_MAX, 0, txHash, p2shScript);
      Signer signer;
      signer.addSpender(std::make_shared<ScriptSpender>(utxo));
      signer.addRecipient(std::make_shared<Recipient_P2WPKH>(
         READHEX("d85c2b71d0060b09c9886aeb815e50991dda124d"), 99990000));
      signer.addSupportingTx(supportingTx.getRef());

      auto feed = std::make_shared<ResolverFeed_SpenderResolutionChecks>();
      feed->hashMap.emplace(scriptHash, msScript);
      signer.setFeed(feed);
      signer.resolvePublicData();
      ASSERT_TRUE(signer.isResolved());

      SecureBinaryData sigData1(sig1);
      signer.injectSignature(0, sigData1, 1);

      ASSERT_TRUE(signer.canLegacySerialize());
      ustx = signer.toString(SignerStringFormat::TxSigCollect_Legacy);
   }

   //the PSBT of the deserialized signer carries a partial sig entry
   //(key type 0x02 | pubkey -> sig) for the key that signed, only
   auto signer2 = Signer::fromString(ustx);
   auto psbtHex = signer2.toPSBT().toHexStr();
   auto partialSigHex = [](const BinaryData& pubkey, const BinaryData& sig)
   {
      return "2202" + pubkey.toHexStr() + "08" + sig.toHexStr();
   };
   EXPECT_NE(psbtHex.find(partialSigHex(pubkeys[1], sig1)), std::string::npos);
   EXPECT_EQ(psbtHex.find("2202" + pubkeys[0].toHexStr()), std::string::npos);
   EXPECT_EQ(psbtHex.find("2202" + pubkeys[2].toHexStr()), std::string::npos);

   //the 3 keys signed, one more than the script needs. Swap the empty sigs
   //that follow the keys for actual ones, and update the size of the input,
   //which comes after the version, magic bytes, 4 empty bytes and txin count
   std::stringstream ss(ustx);
   std::string header, line, stateB64;
   std::getline(ss, header);
   while (std::getline(ss, line) && line[0] != '=') {
      stateB64 += line;
   }
   auto state = BinaryData::fromString(
      BtcUtils::base64_decode(stateB64)).toHexStr();
   for (unsigned i : {0, 2}) {
      auto keyHex = "21" + pubkeys[i].toHexStr();
      auto pos = state.rfind(keyHex + "0000");
      ASSERT_NE(pos, std::string::npos);
      state.replace(pos + keyHex.size(), 2, "08" + sig1.toHexStr());
   }
   auto stateBin = READHEX(state);
   ASSERT_EQ(stateBin[13], 0xfd);
   auto sizePtr = stateBin.getPtr() + 14;
   uint16_t size = READ_UINT16_LE(sizePtr) + 16;
   memcpy(sizePtr, &size, 2);

   stateB64 = BtcUtils::base64_encode(
      std::string(stateBin.getCharPtr(), stateBin.getSize()));
   auto signedUstx = header + "\n";
   for (size_t i = 0; i < stateB64.size(); i += 64) {
      signedUstx += stateB64.substr(i, 64) + "\n";
   }
   signedUstx += std::string(64, '=') + "\n";
   auto signer3 = Signer::fromString(signedUstx);
   EXPECT_TRUE(signer3.isSigned());
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(ExtrasTest, Multisig_SigIndexOutOfRange)
{
   BinaryWriter bwMs;
   bwMs.put_uint8_t(0x51); //OP_1
   for (unsigned i=0; i<2; i++) {
      bwMs.put_uint8_t(33);
      bwMs.put_BinaryData(READHEX(i == 0 ?
         "029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f" :
         "02dab61ff49a14db6a7d02b0cd1fbb78fc4b18312b5b4e54dae4dba2fbfef536d7"));
   }
   bwMs.put_uint8_t(0x52); //OP_2
   bwMs.put_uint8_t(OP_CHECKMULTISIG);
   auto msScript = bwMs.getData();

   StackItem_MultiSig msItem(0, msScript);
   SecureBinaryData sig(READHEX("3006020101020101"));
   SecureBinaryData sigCopy = sig;
   EXPECT_THROW(msItem.setSig(2, sigCopy), ScriptException);
   EXPECT_TRUE(msItem.sigs.empty());

   sigCopy = sig;
   EXPECT_NO_THROW(msItem.setSig(1, sigCopy));
   EXPECT_EQ(msItem.sigs.size(), 1U);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(ExtrasTest, Interpreter_IfAndCastToBool)
{
   //spends a bare output script with the given input script, returns
   //whether the scripts leave a true value on the stack
   auto evaluate = [](const BinaryData& inputScript,
      const BinaryData& outputScript)->bool
   {
      auto txHash = READHEX(std::string(64, '2'));
      UTXO utxo(2000, UINT32_MAX, UINT16_MAX, 0, txHash, outputScript);

      BinaryWriter bw;
      bw.put_uint32_t(1);
      bw.put_var_int(1);
      bw.put_BinaryData(txHash);
      bw.put_uint32_t(0);
      bw.put_var_int(inputScript.getSize());
      bw.put_BinaryData(inputScript);
      bw.put_uint32_t(UINT32_MAX);
      bw.put_var_int(1);
      bw.put_uint64_t(1000);
      bw.put_var_int(1);
      bw.put_uint8_t(0x51);
      bw.put_uint32_t(0);
      auto rawTx = bw.getData();

      auto bctx = BCTX::parse(rawTx);
      TransactionVerifier verifier(*bctx, std::vector<UTXO>{utxo});

      //run the scripts like the verifier does, without the sig count
      //check that a script without sigs never passes
      StackInterpreter interpreter(&verifier, 0);
      try {
         interpreter.processScript(inputScript.getRef(), false);
         interpreter.processScript(outputScript.getRef(), true);
         interpreter.checkState();
      } catch (const ScriptException&) {
         return false;
      }
      return true;
   };

   //IF 1 ELSE 0 ENDIF
   auto ifElse = READHEX("6351670068");
   EXPECT_TRUE(evaluate(READHEX("51"), ifElse));
   EXPECT_FALSE(evaluate(READHEX("00"), ifElse));

   //what follows ENDIF runs: IF ENDIF 0
   EXPECT_FALSE(evaluate(READHEX("5151"), READHEX("636800")));
   EXPECT_TRUE(evaluate(READHEX("5151"), READHEX("636851")));

   //a failure in the IF branch doesn't run the ELSE branch:
   //IF 0 VERIFY ELSE 1 ENDIF
   auto failingIf = READHEX("6300696751" "68");
   EXPECT_FALSE(evaluate(READHEX("51"), failingIf));
   EXPECT_TRUE(evaluate(READHEX("00"), failingIf));

   //IFs in a row are fine, too many of them fail the script
   std::string ifs;
   for (unsigned i=0; i<100; i++) {
      ifs += "516368";
   }
   EXPECT_TRUE(evaluate(READHEX("51"), READHEX(ifs + "51")));
   for (unsigned i=0; i<200; i++) {
      ifs += "516368";
   }
   EXPECT_FALSE(evaluate(READHEX("51"), READHEX(ifs + "51")));

   //negative zero is false, as a condition and as the final stack item
   EXPECT_FALSE(evaluate(READHEX("0180"), ifElse));
   EXPECT_FALSE(evaluate(READHEX("0180"), READHEX("61")));
   EXPECT_FALSE(evaluate(READHEX("020080"), READHEX("61")));

   //128 isn't: 127 1ADD, and SIZE of a 128 byte push
   EXPECT_TRUE(evaluate(READHEX("017f"), READHEX("8b")));
   EXPECT_TRUE(evaluate(
      READHEX("4c80" + std::string(256, '1')), READHEX("82")));
   EXPECT_TRUE(evaluate(READHEX("020180"), READHEX("61")));
   EXPECT_TRUE(evaluate(READHEX("028000"), READHEX("61")));
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(ExtrasTest, TransactionVerifier_NoThrow)
{
   //a tx spending a bare output script that fails: 0 VERIFY
   auto txHash = READHEX(std::string(64, '3'));
   UTXO utxo(2000, UINT32_MAX, UINT16_MAX, 0, txHash, READHEX("0069"));

   BinaryWriter bw;
   bw.put_uint32_t(1);
   bw.put_var_int(1);
   bw.put_BinaryData(txHash);
   bw.put_uint32_t(0);
   bw.put_var_int(1);
   bw.put_uint8_t(0x51);
   bw.put_uint32_t(UINT32_MAX);
   bw.put_var_int(1);
   bw.put_uint64_t(1000);
   bw.put_var_int(1);
   bw.put_uint8_t(0x51);
   bw.put_uint32_t(0);
   auto bctx = BCTX::parse(bw.getData());
   TransactionVerifier verifier(*bctx, std::vector<UTXO>{utxo});

   //noThrow reports the failure, the default lets the script error out
   bool result = true;
   EXPECT_NO_THROW(result = verifier.verify(true));
   EXPECT_FALSE(result);
   EXPECT_THROW(verifier.verify(false), std::exception);
   EXPECT_THROW(verifier.verify(), std::exception);

   //evaluateState doesn't throw either
   TxEvalState state;
   EXPECT_NO_THROW(state = verifier.evaluateState());
   EXPECT_FALSE(state.isValid());
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(ExtrasTest, GetRelevantPubkeys_EmptyPush)
{
   auto sig = READHEX("3006020101020101");
   auto pubkey = READHEX(
      "029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f");
   auto p2pkhScript = BtcUtils::getP2PKHScript(BtcUtils::getHash160(pubkey));

   //final input script: <sig> <pubkey>, then empty pushes: one followed
   //by a push starting with 0x02 (what an empty push would be read as),
   //and one at the very end
   BinaryWriter bwScript;
   bwScript.put_uint8_t(sig.getSize());
   bwScript.put_BinaryData(sig);
   bwScript.put_uint8_t(pubkey.getSize());
   bwScript.put_BinaryData(pubkey);
   bwScript.put_uint8_t(0x4c); //OP_PUSHDATA1, 0 bytes
   bwScript.put_uint8_t(0);
   bwScript.put_uint8_t(2);    //2 byte push
   bwScript.put_uint16_t(0);
   bwScript.put_uint8_t(0x4c); //OP_PUSHDATA1, 0 bytes
   bwScript.put_uint8_t(0);

   //supporting tx, one output to the pubkey
   BinaryWriter bwTx;
   bwTx.put_uint32_t(1);
   bwTx.put_var_int(1);
   bwTx.put_BinaryData(READHEX(std::string(64, '0')));
   bwTx.put_uint32_t(0);
   bwTx.put_var_int(0);
   bwTx.put_uint32_t(UINT32_MAX);
   bwTx.put_var_int(1);
   bwTx.put_uint64_t(100000000);
   bwTx.put_var_int(p2pkhScript.getSize());
   bwTx.put_BinaryData(p2pkhScript);
   bwTx.put_uint32_t(0);
   auto supportingTx = bwTx.getData();
   auto txHash = BtcUtils::getHash256(supportingTx);

   UTXO utxo(100000000, UINT32_MAX, UINT16_MAX, 0, txHash, p2pkhScript);
   Signer signer;
   signer.addSpender(std::make_shared<ScriptSpender>(utxo));
   signer.addRecipient(std::make_shared<Recipient_P2WPKH>(
      READHEX("d85c2b71d0060b09c9886aeb815e50991dda124d"), 99990000));
   signer.addSupportingTx(supportingTx.getRef());

   //the input map ends with its 0, then the output map's 0
   auto psbt = signer.toPSBT();
   ASSERT_EQ(psbt.getSliceRef(psbt.getSize() - 2, 2), READHEX("0000"));

   //add the final input script to the input map
   BinaryWriter bw;
   bw.put_BinaryDataRef(psbt.getSliceRef(0, psbt.getSize() - 2));
   bw.put_var_int(1);
   bw.put_uint8_t(0x07); //PSBT_IN_FINAL_SCRIPTSIG
   bw.put_var_int(bwScript.getSize());
   bw.put_BinaryData(bwScript.getData());
   bw.put_uint8_t(0);    //end of the input map
   bw.put_uint8_t(0);    //end of the output map

   auto signer2 = Signer::fromPSBT(bw.getDataRef());
   auto spender = signer2.getSpender(0);
   ASSERT_TRUE(spender->isResolved());

   auto keys = spender->getRelevantPubkeys();
   ASSERT_EQ(keys.size(), 1U);
   EXPECT_EQ(keys[0].sig, sig);
   EXPECT_EQ(keys[0].pubkey, pubkey);
}

////////////////////////////////////////////////////////////////////////////////
class ExtrasTest_Mainnet : public ::testing::Test
{
protected:

   /////////////////////////////////////////////////////////////////////////////
   void SetUp() override
   {
      FileUtils::removeDirectory(homedir_);
      std::filesystem::create_directory(homedir_);

      Config::DBSettings::setServiceType(SERVICE_UNITTEST);
      Config::parseArgs({
         "--offline",
         "--datadir=./fakehomedir",
         "--satoshi-datadir=./blkfiletest" },
         Config::ProcessType::DB);

      wallet1id = "wallet1";
      wallet2id = "wallet2";
   }

   /////////////////////////////////////////////////////////////////////////////
   void TearDown() override
   {
      FileUtils::removeDirectory(homedir_);

      Config::reset();
      CLEANUP_ALL_TIMERS();
   }

   std::filesystem::path homedir_{"./fakehomedir"sv};

   std::string wallet1id;
   std::string wallet2id;
};

////////////////////////////////////////////////////////////////////////////////
TEST_F(ExtrasTest_Mainnet, Bip32PathDiscovery)
{
   auto rawEntropy = Cryptography::PRNG::generateRandomStrong(32);

   BIP32_Node node;
   node.initFromSeed(rawEntropy);
   auto masterFingerprint = node.getThisFingerprint();

   std::vector<uint32_t> derPath = { 0x8000002C, 0x80000000, 0x80000000 };
   for (auto& step : derPath) {
      node.derivePrivate(step);
   }
   node.derivePublic(0);

   std::map<BinaryData, std::vector<uint32_t>> keyAndPath;
   for (unsigned i=0; i<10; i++) {
      auto nodeSoft = node;
      nodeSoft.derivePublic(i);

      std::vector<uint32_t> path = { masterFingerprint };
      path.insert(path.end(), derPath.begin(), derPath.end());
      path.push_back(0);
      path.push_back(i);

      keyAndPath.emplace(nodeSoft.getPublicKey(), path);
   }

   std::filesystem::path wltPath;
   {
      Wallets::IO::CreateWalletParams params{
         homedir_,
         Passphrase::SetNew{1ms, 0, {}},
         Passphrase::SetNew{1ms, 0, {}},
         nullptr, 10
      };
      std::unique_ptr<Seeds::ClearTextSeed> seed(
         new Seeds::ClearTextSeed_BIP32(
            rawEntropy, Seeds::SeedType::BIP32_Structured));
      auto wallet = Wallets::AssetWallet_Single::createFromSeed(
         std::move(seed), params);

      wltPath = wallet->getDbFilename();
      auto woWalletPath = Wallets::AssetWallet::forkWatchingOnly(
         Wallets::IO::ReadOnlyFileParams{wltPath, {}},
         Passphrase::SetNew{}
      );
      auto woWallet = Wallets::AssetWallet::loadMainWalletFromFile(
         Wallets::IO::ReadOnlyFileParams{woWalletPath, {}});
      auto woWalletSingle = std::dynamic_pointer_cast<Wallets::AssetWallet_Single>(woWallet);

      auto resolver = std::make_shared<ResolverFeed_AssetWalletSingle>(wallet);
      for (auto& keyPathPair : keyAndPath) {
         auto resolvedPath = resolver->resolveBip32PathForPubkey(keyPathPair.first);
         std::vector<unsigned> pathVec;
         pathVec.push_back(resolvedPath.getThisFingerprint());
         pathVec.insert(pathVec.end(),
            resolvedPath.getPath().begin(), resolvedPath.getPath().end());
         EXPECT_EQ(pathVec, keyPathPair.second);
      }

      auto resolverPublic = std::make_shared<ResolverFeed_AssetWalletSingle>(woWalletSingle);
      for (auto& keyPathPair : keyAndPath) {
         auto resolvedPath = resolver->resolveBip32PathForPubkey(keyPathPair.first);
         std::vector<unsigned> pathVec;
         pathVec.push_back(resolvedPath.getThisFingerprint());
         pathVec.insert(pathVec.end(),
            resolvedPath.getPath().begin(), resolvedPath.getPath().end());
         EXPECT_EQ(pathVec, keyPathPair.second);
      }
   }

   //reopen the wallet, check again
   {
      auto loadedWlt = Wallets::AssetWallet::loadMainWalletFromFile(
         Wallets::IO::ReadOnlyFileParams{wltPath, {}});
      auto loadedWltSingle = std::dynamic_pointer_cast<Wallets::AssetWallet_Single>(loadedWlt);
      auto resolver = std::make_shared<ResolverFeed_AssetWalletSingle>(loadedWltSingle);

      for (auto& keyPathPair : keyAndPath) {
         auto resolvedPath = resolver->resolveBip32PathForPubkey(keyPathPair.first);
         std::vector<unsigned> pathVec;
         pathVec.push_back(resolvedPath.getThisFingerprint());
         pathVec.insert(pathVec.end(),
            resolvedPath.getPath().begin(), resolvedPath.getPath().end());
         EXPECT_EQ(pathVec, keyPathPair.second);
      }
   }
}

////////////////////////////////////////////////////////////////////////////////
////////////////////////////////////////////////////////////////////////////////
// The utxo scripts of a PSBT reach the script interpreter: loading the PSBT
// resolves them (ScriptSpender::fromPSBT) and the signed state the GUI asks
// the bridge for runs them (getSignedStateForInput ->
// Signer::evaluateSignedState -> Signer::verify). The scripts below are
// malformed, the PSBT has to load and evaluate as not signed.
class MalformedScriptTest : public ExtrasTest
{
protected:
   //a PSBT spending a witness utxo of 100000 sats locked by utxoScript, to
   //one P2WPKH output (or no output). finalScriptSig, when not empty, is
   //the input's final scriptSig, so that evaluateSignedState runs the
   //scripts
   static BinaryData makePSBT(const BinaryData& utxoScript,
      const BinaryData& finalScriptSig, bool withOutput = true)
   {
      BinaryWriter unsignedTx;
      unsignedTx.put_uint32_t(2);
      unsignedTx.put_var_int(1);
      unsignedTx.put_BinaryData(READHEX(
         "1111111111111111111111111111111111111111111111111111111111111111"));
      unsignedTx.put_uint32_t(0);
      unsignedTx.put_var_int(0);
      unsignedTx.put_uint32_t(UINT32_MAX);
      if (withOutput) {
         auto outputScript = READHEX(
            "00145555555555555555555555555555555555555555");
         unsignedTx.put_var_int(1);
         unsignedTx.put_uint64_t(1000);
         unsignedTx.put_var_int(outputScript.getSize());
         unsignedTx.put_BinaryData(outputScript);
      } else {
         unsignedTx.put_var_int(0);
      }
      unsignedTx.put_uint32_t(0);

      BinaryWriter witnessUtxo;
      witnessUtxo.put_uint64_t(100000);
      witnessUtxo.put_var_int(utxoScript.getSize());
      witnessUtxo.put_BinaryData(utxoScript);

      BinaryWriter psbt;
      psbt.put_BinaryData(READHEX("70736274ff"));

      //globals
      psbt.put_var_int(1);
      psbt.put_uint8_t(PSBT::ENUM_GLOBAL::PSBT_GLOBAL_UNSIGNED_TX);
      psbt.put_var_int(unsignedTx.getSize());
      psbt.put_BinaryData(unsignedTx.getData());
      psbt.put_uint8_t(0);

      //input
      psbt.put_var_int(1);
      psbt.put_uint8_t(PSBT::ENUM_INPUT::PSBT_IN_WITNESS_UTXO);
      psbt.put_var_int(witnessUtxo.getSize());
      psbt.put_BinaryData(witnessUtxo.getData());
      if (!finalScriptSig.empty()) {
         psbt.put_var_int(1);
         psbt.put_uint8_t(PSBT::ENUM_INPUT::PSBT_IN_FINAL_SCRIPTSIG);
         psbt.put_var_int(finalScriptSig.getSize());
         psbt.put_BinaryData(finalScriptSig);
      }
      psbt.put_uint8_t(0);

      //output
      if (withOutput) {
         psbt.put_uint8_t(0);
      }
      return psbt.getData();
   }

   //loads the PSBT and evaluates its signed state
   static void checkNotSigned(const BinaryData& psbt)
   {
      auto signer = Signer::fromPSBT(psbt.getRef());
      ASSERT_EQ(signer.getTxInCount(), 1U);

      auto evalState = signer.evaluateSignedState();
      EXPECT_FALSE(evalState.isValid());
      EXPECT_FALSE(evalState.getSignedStateForInput(0).isValid());
   }

   //a 66 byte push that passes for a signature with SIGHASH_ALL
   const std::string sigPush_ = "42"
      "3030303030303030303030303030303030303030303030303030303030303030"
      "303030303030303030303030303030303030303030303030303030303030303030"
      "01";

   //33 byte compressed pubkey push
   const std::string pubKeyPush_ = "21"
      "027979797979797979797979797979797979797979797979797979797979797979";
};

////////////////////////////////////////////////////////////////////////////////
TEST_F(MalformedScriptTest, Drop_EmptyStack)
{
   //OP_1 | OP_DROP OP_DROP and OP_1 | OP_2DROP: popping the vector of an
   //empty stack (UB) instead of throwing
   checkNotSigned(makePSBT(READHEX("7575"), READHEX("51")));
   checkNotSigned(makePSBT(READHEX("6d"), READHEX("51")));
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(MalformedScriptTest, Pick_NegativeIndex)
{
   //OP_1 | -2 OP_PICK: a negative index passed the stack size check
   checkNotSigned(makePSBT(READHEX("018279"), READHEX("51")));
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(MalformedScriptTest, Roll_NegativeIndex)
{
   //OP_1 | -1 OP_ROLL: a negative index rolled nothing and the script
   //went on to leave OP_1 on the stack
   checkNotSigned(makePSBT(READHEX("01817a"), READHEX("51")));
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(MalformedScriptTest, CheckSig_TxWithoutOutputs)
{
   //<sig> | <pubkey> OP_CHECKSIG, the unsigned tx has no outputs: the legacy
   //sighash serialized txouts_[0] of an empty vector
   checkNotSigned(makePSBT(
      READHEX(pubKeyPush_ + "ac"), READHEX(sigPush_), false));
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(MalformedScriptTest, Resolver_UnresolvedItem)
{
   //bare OP_CHECKSIG: the stack resolver gives the pubkey item no value
   //and resolveStack dereferenced it when loading the PSBT
   auto signer = Signer::fromPSBT(makePSBT(READHEX("ac"), {}).getRef());
   EXPECT_EQ(signer.getTxInCount(), 1U);
   EXPECT_FALSE(signer.evaluateSignedState().isValid());
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(MalformedScriptTest, Resolver_UnresolvedReference)
{
   //bare OP_EQUALVERIFY: same, through resolveReferenceValue
   auto signer = Signer::fromPSBT(makePSBT(READHEX("88"), {}).getRef());
   EXPECT_EQ(signer.getTxInCount(), 1U);
   EXPECT_FALSE(signer.evaluateSignedState().isValid());
}

////////////////////////////////////////////////////////////////////////////////
////////////////////////////////////////////////////////////////////////////////
// Signer::fromPSBT has to carry the unsigned tx's nLockTime and each txin's
// nSequence over. The BIP174 vector in ExtrasTest.PSBT uses the default
// values (0 and 0xffffffff), so it can't tell. This uses the same inputs,
// outputs and keys with non default values.
class PSBTLockTimeSequenceTest : public ExtrasTest
{
protected:
   void SetUp() override
   {
      ExtrasTest::SetUp();

      //keys 0' to 3' under m/0'/0' of the BIP174 test vector's seed
      BIP32_Node node;
      node.initFromBase58(SecureBinaryData::fromString(
         "tprv8ZgxMBicQKsPd9TeAdPADNnSyH9SSUUbTVeFszDE23Ki6TBB5nCefAdHkK8Fm3qMQR6sHwA56zqRmKmxnHk37JkiFzvncDqoKmPWubu7hDF"));
      node.derivePrivate(0x80000000);
      node.derivePrivate(0x80000000);
      for (unsigned i=0; i<4; i++) {
         auto nodeCopy = node;
         nodeCopy.derivePrivate(i ^ 0x80000000);
         privKeys_.emplace_back(nodeCopy.movePrivateKey());
      }

      Tx tx(READHEX("0200000000010158e87a21b56daf0c23be8e7070456c336f7cbaa5c8757924f545887bb2abdd7501000000171600145f275f436b09a8cc9a2eb2a2f528485c68a56323feffffff02d8231f1b0100000017a914aed962d6654f9a2b36608eb9d64d2b260db4f1118700c2eb0b0000000017a914b7f5faf40e3d40a5a459b1db3535f2b72fa921e88702483045022100a22edcc6e5bc511af4cc4ae0de0fcd75c7e04d8c1c3a8aa9d820ed4b967384ec02200642963597b9b1bc22c75e9f3e117284a962188bf5e8a74c895089046a20ad770121035509a48eb623e10aace8bfd0212fdb8a8e5af3c94b0b133b95e114cab89e4f7965000000"));
      auto txOut = tx.getTxOutCopy(1);
      utxo_ = UTXO(txOut.getAmount(), UINT16_MAX, UINT16_MAX, 1,
         tx.getThisHash(), txOut.getScript());
   }

   Signer createSigner() const
   {
      //the BIP174 vector's unsigned tx, with lockTime_ and sequences_
      auto hashFromHexits = [](const std::string& hexits)->BinaryData
      {
         //txids read byte reversed
         auto hash = READHEX(hexits);
         BinaryData hashBE; hashBE.resize(32);
         auto hashPtr = hash.getPtr();
         auto hashBEPtr = (uint8_t*)hashBE.getPtr();
         for (unsigned i=0; i<32; i++) {
            hashBEPtr[i] = hashPtr[31-i];
         }
         return hashBE;
      };

      Signer signer;
      signer.setVersion(2);
      signer.setLockTime(lockTime_);

      auto spender0 = std::make_shared<ScriptSpender>(hashFromHexits(
         "75ddabb27b8845f5247975c8a5ba7c6f336c4570708ebe230caf6db5217ae858"), 0);
      spender0->setSequence(sequences_[0]);
      signer.addSpender(spender0);

      auto spender1 = std::make_shared<ScriptSpender>(hashFromHexits(
         "1dea7cd05979072a3578cab271c02244ea8a090bbb46aa680a65ecd027048d83"), 1);
      spender1->setSequence(sequences_[1]);
      signer.addSpender(spender1);

      signer.addRecipient(std::make_shared<Recipient_P2WPKH>(
         READHEX("d85c2b71d0060b09c9886aeb815e50991dda124d"), 149990000));
      signer.addRecipient(std::make_shared<Recipient_P2WPKH>(
         READHEX("00aea9a2e5f0f876a588df5546e8742d1d87008f"), 100000000));
      return signer;
   }

   std::shared_ptr<ResolverUtils::TestResolverFeed> createFeed(
      const std::vector<unsigned>& privKeyIds) const
   {
      //the redeem and witness scripts of both inputs, and the given keys
      auto feed = std::make_shared<ResolverUtils::TestResolverFeed>();
      for (auto id : privKeyIds) {
         feed->addPrivKey(privKeys_[id], true);
      }

      //p2sh multisig input
      auto msScript1 = READHEX("5221029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f2102dab61ff49a14db6a7d02b0cd1fbb78fc4b18312b5b4e54dae4dba2fbfef536d752ae");
      feed->addValPair(BtcUtils::getHash160(msScript1), msScript1);

      //p2sh-p2wsh multisig input
      auto msScript2 = READHEX("522103089dc10c7ac6db54f91329af617333db388cead0c231f723379d1b99030b02dc21023add904f3d6dcf59ddb906b0dee23529b7ffb9ed50e5e86151926860221f0e7352ae");
      auto hash256 = BtcUtils::getSha256(msScript2);
      feed->addValPair(hash256, msScript2);
      auto p2wshScript = BtcUtils::getP2WSHOutputScript(hash256);
      feed->addValPair(BtcUtils::getHash160(p2wshScript), p2wshScript);
      return feed;
   }

   Signer createResolvedSigner(const std::vector<unsigned>& privKeyIds) const
   {
      //the unsigned tx with what it takes to resolve and sign both inputs
      auto signer = createSigner();
      signer.populateUtxo(utxo_);
      signer.addSupportingTx(READHEX("0200000001aad73931018bd25f84ae400b68848be09db706eac2ac18298babee71ab656f8b0000000048473044022058f6fc7c6a33e1b31548d481c826c015bd30135aad42cd67790dab66d2ad243b02204a1ced2604c6735b6393e5b41691dd78b00f0c5942fb9f751856faa938157dba01feffffff0280f0fa020000000017a9140fb9463421696b82c833af241c78c17ddbde493487d0f20a270100000017a91429ca74f8a08f81999428185c97b5d852e4063f618765000000"));
      signer.setFeed(createFeed(privKeyIds));
      return signer;
   }

   BinaryData createSignedTx() const
   {
      //the tx signed with all 4 keys, without going through a PSBT
      auto signer = createResolvedSigner({0, 1, 2, 3});
      signer.sign();
      return signer.serializeSignedTx();
   }

   Signer importPSBT(const BinaryData& psbt, const char* what) const
   {
      //imports the PSBT, checks the tx fields and that it exports back as is
      SCOPED_TRACE(what);
      auto signer = Signer::fromPSBT(psbt);
      EXPECT_EQ(signer.getLockTime(), lockTime_);
      for (unsigned i=0; i<sequences_.size(); i++) {
         EXPECT_EQ(signer.getTxInSequence(i), sequences_[i]);
      }
      EXPECT_EQ(signer.toPSBT().toHexStr(), psbt.toHexStr());
      return signer;
   }

   const uint32_t lockTime_ = 850000;
   const std::vector<uint32_t> sequences_{ 0xfffffffd, 0xfffffffe };
   std::vector<SecureBinaryData> privKeys_;
   UTXO utxo_;
};

////////////////////////////////////////////////////////////////////////////////
TEST_F(PSBTLockTimeSequenceTest, FromPSBT)
{
   auto signedTx = createSignedTx();

   /* test starts here */

   //unsigned
   {
      auto signer = createSigner();
      importPSBT(signer.toPSBT(), "unsigned");
   }

   //resolved, signed after the import: the sighash has to commit to the
   //imported nLockTime and nSequence, so it yields the reference tx
   {
      auto signer = createResolvedSigner({});
      signer.resolvePublicData();
      auto signer2 = importPSBT(signer.toPSBT(), "resolved");

      signer2.setFeed(createFeed({0, 1, 2, 3}));
      signer2.sign();
      EXPECT_EQ(signer2.serializeSignedTx().toHexStr(), signedTx.toHexStr());
   }

   //partial sigs made before the export have to verify after the import
   {
      auto signerHalf1 = createResolvedSigner({0, 2});
      signerHalf1.sign();
      auto signer = importPSBT(signerHalf1.toPSBT(), "half 1");

      auto signerHalf2 = createResolvedSigner({1, 3});
      signerHalf2.sign();
      auto signer2 = importPSBT(signerHalf2.toPSBT(), "half 2");

      signer.merge(signer2);
      EXPECT_TRUE(signer.verify());
      EXPECT_EQ(signer.serializeSignedTx().toHexStr(), signedTx.toHexStr());

      //finalized
      auto signer3 = importPSBT(signer.toPSBT(), "finalized");
      EXPECT_EQ(signer3.serializeSignedTx().toHexStr(), signedTx.toHexStr());
   }
}

////////////////////////////////////////////////////////////////////////////////
////////////////////////////////////////////////////////////////////////////////
// Signer::getSpender and Signer::injectSignature take an input index: an
// index equal to the spender count has to throw, like any index past it
namespace {
   std::shared_ptr<ScriptSpender> outpointSpender(uint8_t tag, unsigned id)
   {
      BinaryData hash;
      hash.resize(32);
      memset(hash.getPtr(), tag, 32);
      return std::make_shared<ScriptSpender>(hash, id);
   }
}

////////////////////////////////////////////////////////////////////////////////
TEST(SignerIndexTest, GetSpender_OutOfRange)
{
   Signer signer;

   //empty signer: index 0 read through the vector's null data pointer
   EXPECT_THROW(signer.getSpender(0), ScriptException);

   signer.addSpender(outpointSpender(0xaa, 0));
   signer.addSpender(outpointSpender(0xbb, 1));
   ASSERT_EQ(signer.getTxInCount(), 2U);

   EXPECT_NO_THROW(signer.getSpender(1));
   EXPECT_THROW(signer.getSpender(2), ScriptException);
}

////////////////////////////////////////////////////////////////////////////////
TEST(SignerIndexTest, InjectSignature_OutOfRange)
{
   Signer signer;
   signer.addSpender(outpointSpender(0xaa, 0));

   SecureBinaryData sig(71);
   EXPECT_THROW(signer.injectSignature(1, sig), std::runtime_error);
}

////////////////////////////////////////////////////////////////////////////////
////////////////////////////////////////////////////////////////////////////////
// Now actually execute all the tests
////////////////////////////////////////////////////////////////////////////////
GTEST_API_ int main(int argc, char **argv)
{
#ifdef _WIN32
   WSADATA wsaData;
   WORD wVersion = MAKEWORD(2, 0);
   WSAStartup(wVersion, &wsaData);
#endif

   srand(time(0));
   std::cout << "Running main() from gtest_main.cc\n";

   Cryptography::ECDSA::setupContext();

   testing::InitGoogleTest(&argc, argv);
   int exitCode = RUN_ALL_TESTS();
   Cryptography::ECDSA::shutdown();

   FLUSHLOG();
   CLEANUPLOG();

   return exitCode;
}
