////////////////////////////////////////////////////////////////////////////////
//                                                                            //
//  Copyright (C) 2016-2026, goatpig                                          //
//  Distributed under the MIT license                                         //
//  See LICENSE-MIT or https://opensource.org/licenses/MIT                    //
//                                                                            //
////////////////////////////////////////////////////////////////////////////////

#include "Container.h"
#include <Utils/BtcUtils.h>
#include <Utils/Cryptography.h>

#include <Wallets/Wallets.h>
#include <Wallets/Addresses.h>
#include <Wallets/Accounts/AddressAccounts.h>
#include <Wallets/Accounts/AccountTypes.h>
#include <Wallets/Seeds/Backups.h>
#include <BlockchainDatabase/txio.h>
#include <AsyncClient.h>
#include "TxIOCache.h"

using namespace Armory;
using namespace Armory::Bridge;

namespace {
   //addresses to have past the last one used on chain, for a wallet that is
   //behind its own history, and how many to add at least when there are less
   constexpr int MIN_UNUSED_ADDRESSES = 100;
   constexpr int EXTEND_LOOKUP = 500;
}

////////////////////////////////////////////////////////////////////////////////
////
//// WalletContainer
////
////////////////////////////////////////////////////////////////////////////////
WalletContainer::WalletContainer(
   const Wallets::WalletId& wltId,
   const Wallets::AddressAccountId& accId,
   std::shared_ptr<TxIOCache> cache) :
   wltId_(wltId), accountId_(accId), cache_(cache)
{
   dbId_ = Cryptography::PRNG::fortuna.generateRandom(6).toHexStr();
   chainDataMain_.reset();
   chainDataZC_.reset();
}

////////
const std::string& WalletContainer::getDbId() const
{
   return dbId_;
}

const Wallets::WalletId& WalletContainer::getWalletId() const
{
   return wltId_;
}

const Wallets::AddressAccountId& WalletContainer::getAccountId() const
{
   return accountId_;
}

////////////////////////////////////////////////////////////////////////////////
void WalletContainer::setWalletPtr(std::shared_ptr<Wallets::AssetWallet> wltPtr,
   const Wallets::AddressAccountId& accId)
{
   wallet_ = wltPtr;
   auto acc = wallet_->getAccountForID(accId);
   auto assetAccountIds = acc->getAccountIdSet();

   for (const auto& aaId : assetAccountIds) {
      auto accPtr = acc->getAccountForID(aaId);
      if (accPtr == nullptr) {
         throw std::runtime_error("[setWalletPtr] missing asset account id");
      }
      highestUsedIndex_.emplace(aaId, accPtr->getHighestUsedIndex());
   }
}

////////////////////////////////////////////////////////////////////////////////
void WalletContainer::setBdvPtr(std::shared_ptr<AsyncClient::BlockDataViewer> bdv)
{
   bdvPtr_ = bdv;
}

void WalletContainer::cleanupBdvPtr()
{
   asyncWlt_.reset();
   bdvPtr_.reset();

   //the chain data came from that bdv
   resetCache();
}

////////////////////////////////////////////////////////////////////////////////
std::shared_ptr<Wallets::AssetWallet> WalletContainer::getWalletPtr() const
{
   return wallet_;
}

////////////////////////////////////////////////////////////////////////////////
std::shared_ptr<Accounts::AddressAccount>
WalletContainer::getAddressAccount() const
{
   auto accPtr = wallet_->getAccountForID(accountId_);
   return accPtr;
}

////////////////////////////////////////////////////////////////////////////////
void WalletContainer::resetCache()
{
   //runs on the notification thread: the readers of the chain data take the
   //cache lock, as resolveTxios does. They check both pointers, since the
   //update resolves the main and zc chain data one after the other
   ReentrantLock lock(cache_.get());
   chainDataMain_.reset();
   chainDataZC_.reset();
}

////////////////////////////////////////////////////////////////////////////////
void WalletContainer::registerWithBDV(bool isNew)
{
   if (bdvPtr_ == nullptr) {
      throw OfflineException();
   }
   resetCache();

   auto accPtr = wallet_->getAccountForID(accountId_);
   const auto& addrMap = accPtr->getAddressHashMap();

   std::set<BinaryData> addrSet;
   for (const auto& addrIt : addrMap) {
      addrSet.emplace(addrIt.first);
   }

   //convert set to vector
   std::vector<BinaryData> addrVec;
   addrVec.insert(addrVec.end(), addrSet.begin(), addrSet.end());

   asyncWlt_ = std::make_shared<AsyncClient::BtcWallet>(
      bdvPtr_->getWalletObj(dbId_));
   asyncWlt_->registerAddresses(addrVec, isNew);
}

////////////////////////////////////////////////////////////////////////////////
void WalletContainer::unregisterFromBDV()
{
   if (bdvPtr_ == nullptr) {
      throw OfflineException();
   }
   if (asyncWlt_ == nullptr) {
      throw OfflineException();
   }
   asyncWlt_->unregister();
}

Types::Amount WalletContainer::getFullBalance() const
{
   ReentrantLock lock(cache_.get());
   if (chainDataMain_ == nullptr || chainDataZC_ == nullptr) {
      return 0;
   }
   return chainDataMain_->totalBalance + chainDataZC_->totalBalance;
}

Types::Amount WalletContainer::getSpendableBalance() const
{
   ReentrantLock lock(cache_.get());
   if (chainDataMain_ == nullptr || chainDataZC_ == nullptr) {
      return 0;
   }
   return chainDataMain_->spendableBalance + chainDataZC_->spendableBalance;
}

Types::Amount WalletContainer::getUnconfirmedBalance() const
{
   ReentrantLock lock(cache_.get());
   if (chainDataMain_ == nullptr || chainDataZC_ == nullptr) {
      return 0;
   }
   return chainDataMain_->unconfirmedBalance + chainDataZC_->unconfirmedBalance;
}

size_t WalletContainer::getTxCount() const
{
   ReentrantLock lock(cache_.get());
   if (chainDataMain_ == nullptr || chainDataZC_ == nullptr) {
      return 0;
   }
   return chainDataMain_->txCount + chainDataZC_->txCount;
}

////////////////////////////////////////////////////////////////////////////////
Wallets::AssetKeyType WalletContainer::getHighestUsedIndex() const
{
   auto accPtr = wallet_->getAccountForID(accountId_);
   if (accPtr == nullptr) {
      throw std::runtime_error("[getHighestUsedIndex] invalid acc id");
   }

   auto outerAccId = accPtr->getOuterAccountID();
   if (!outerAccId.isValid()) {
      throw std::runtime_error("[getHighestUsedIndex] invalid outer acc id");
   }

   auto indexIter = highestUsedIndex_.find(outerAccId);
   if (indexIter == highestUsedIndex_.end()) {
      throw std::runtime_error("[getHighestUsedIndex] missing index for id");
   }

   return indexIter->second;
}

////////////////////////////////////////////////////////////////////////////////
bool WalletContainer::synchronizeAddressChainState()
{
   /***
      This code compares wallet asset chain length and address types vs
      on-chain data and reconciliates them. Crucial when restoring wallets.

      Returns true if addresses were added to a chain that was used close to
      its end, there can be more past it. They have to be registered.
   ***/

   std::set<Types::ScrAddr> usedAddresses;
   {
      //registering this wallet from another thread resets its chain data, the
      //refresh for that brings us back here
      ReentrantLock lock(cache_.get());
      if (chainDataMain_ == nullptr || chainDataZC_ == nullptr) {
         return false;
      }
      for (const auto& amountPair : chainDataMain_->valueMap) {
         usedAddresses.emplace(amountPair.first);
      }
      for (const auto& amountPair : chainDataZC_->valueMap) {
         usedAddresses.emplace(amountPair.first);
      }
   }

   std::map<Wallets::AssetAccountId, Wallets::AssetKeyType> topIndexMap;
   std::map<Wallets::AssetId, AddressEntryType> addressesToUpdate;
   std::set<Wallets::AssetId> matchingTypes;
   auto account = wallet_->getAccountForID(accountId_);

   auto parseChainData = [
      &topIndexMap, &addressesToUpdate, &matchingTypes, accPtr=account]
   (const std::set<Types::ScrAddr>& scrAddrs)
   {
      for (const auto& scrAddr : scrAddrs) {
         try {
            const auto& assetPair = accPtr->getAssetIDPairForAddr(scrAddr);
            auto topIdIter = topIndexMap.find(
               assetPair.first.getAssetAccountId());
            if (topIdIter == topIndexMap.end()) {
               topIdIter = topIndexMap.emplace(
                  assetPair.first.getAssetAccountId(), -1).first;
            }

            //check instantiated type matches on-chain address
            auto addrPtr = accPtr->getAddressEntryForID(assetPair.first);
            if (addrPtr->getType() != assetPair.second) {
               addressesToUpdate.emplace(assetPair);
            } else {
               matchingTypes.emplace(assetPair.first);
            }

            //track top used index
            auto idKey = assetPair.first.getAssetKey();
            if (idKey > topIdIter->second) {
               topIdIter->second = idKey;
            }
         } catch (const Accounts::AccountException&) {
            LOGWARN << "have count for unknown ScrAddr " << scrAddr.toHexStr()
               << " in wallet/account " << accPtr->getID().toHexStr();
            continue;
         }
      }
   };

   parseChainData(usedAddresses);

   //compare effective top index with known top index
   bool wasExtended = false;
   for (const auto& indexPair : topIndexMap) {
      auto iter = highestUsedIndex_.find(indexPair.first);
      if (iter == highestUsedIndex_.end()) {
         LOGWARN << "have an index for an unknown account: "
            << indexPair.first.toHexStr();
         continue;
      }
      if (indexPair.second > iter->second) {
         //the wallet didn't know about this address, look further if it's
         //one of the last
         auto assetAccPtr = account->getAccountForID(indexPair.first);
         auto lastIndex = assetAccPtr->getLastComputedIndex();
         if (indexPair.second > assetAccPtr->getHighestUsedIndex() &&
            lastIndex - indexPair.second < MIN_UNUSED_ADDRESSES) {
            account->extendPublicChain(wallet_->getIface(), indexPair.first,
               std::max(EXTEND_LOOKUP, lastIndex), [](int){});
            if (assetAccPtr->getLastComputedIndex() > lastIndex) {
               wasExtended = true;
            }
         }

         Wallets::AssetId assetId{indexPair.first, indexPair.second};
         account->markAssetAsHighestUsed(wallet_->getIface(), assetId);
      }
   }

   //with chain length established, we can force address types
   for (const auto& assetPair : addressesToUpdate) {
      if (matchingTypes.find(assetPair.first) != matchingTypes.end()) {
         //used with several types, the current one is fine
         continue;
      }
      wallet_->updateAddressEntryType(assetPair.first, assetPair.second);
   }
   return wasExtended;
}

////////////////////////////////////////////////////////////////////////////////
std::map<Types::ScrAddr, Amounts> WalletContainer::getAddrBalanceMap() const
{
   ReentrantLock lock(cache_.get());
   if (chainDataMain_ == nullptr || chainDataZC_ == nullptr) {
      return {};
   }
   std::map<Types::ScrAddr, Amounts> result;
   for (const auto& values : chainDataMain_->valueMap) {
      auto zcIter = chainDataZC_->valueMap.find(values.first);
      if (zcIter == chainDataZC_->valueMap.end()) {
         result.emplace(values.first, Amounts{
            static_cast<Types::Amount>(values.second.fullBalance),
            static_cast<Types::Amount>(values.second.spendableBalance),
            static_cast<Types::Amount>(values.second.unconfirmedBalance),
            values.second.txCount
         });
      } else {
         result.emplace(values.first, Amounts{
            static_cast<Types::Amount>(
               values.second.fullBalance + zcIter->second.fullBalance),
            static_cast<Types::Amount>(
               values.second.spendableBalance + zcIter->second.spendableBalance),
            static_cast<Types::Amount>(
               values.second.unconfirmedBalance + zcIter->second.unconfirmedBalance),
            values.second.txCount + zcIter->second.txCount
         });
      }
   }
   for (const auto& values : chainDataZC_->valueMap) {
      if (result.find(values.first) != result.end()) {
         continue;
      }
      result.emplace(values.first, Amounts{
         static_cast<Types::Amount>(values.second.fullBalance),
         static_cast<Types::Amount>(values.second.spendableBalance),
         static_cast<Types::Amount>(values.second.unconfirmedBalance),
         values.second.txCount
      });
   }
   return result;
}

////////////////////////////////////////////////////////////////////////////////
std::vector<AddressBookEntry> WalletContainer::getAddressBook() const
{
   auto addrHashMap = cache_->getAddressBook(
      [this](const Types::ScrAddr& scrAddr)->bool
      { return this->hasScrAddr(scrAddr); }
   );

   std::vector<AddressBookEntry> result;
   result.reserve(addrHashMap.size());
   for (auto& hashSet : addrHashMap) {
      AddressBookEntry ae{hashSet.first.getRef()};
      for (auto& hash : hashSet.second) {
         ae.addTxHash(std::move(hash));
      }
      result.emplace_back(std::move(ae));
   }
   return result;
}

////////////////////////////////////////////////////////////////////////////////
std::map<Types::ScrAddr, std::shared_ptr<AddressEntry>>
WalletContainer::getUpdatedAddressMap()
{
   auto mapMove = std::move(updatedAddressMap_);
   updatedAddressMap_.clear();
   return mapMove;
}

////////////////////////////////////////////////////////////////////////////////
std::unique_ptr<Seeds::WalletBackup> WalletContainer::getBackupStrings(
   bool isPriv, const Passphrase::UnlockFunc& passLbd) const
{
   auto wltSingle = std::dynamic_pointer_cast<Wallets::AssetWallet_Single>(wallet_);
   if (wltSingle == nullptr) {
      LOGERR << "WalletContainer::getBackupStrings: unexpected wallet type";
      throw std::runtime_error(
         "WalletContainer::getBackupStrings: unexpected wallet type");
   }

   auto lock = wltSingle->lockDecryptedContainer(passLbd);
   auto backupStrings = Seeds::Helpers::getWalletBackup(wltSingle, isPriv);
   return backupStrings;
}

void WalletContainer::changePassphrase(const Passphrase::UnlockFunc& unlockLbd,
   Passphrase::SetNew& setLbd, bool isPriv)
{
   auto wltSingle = std::dynamic_pointer_cast<Wallets::AssetWallet_Single>(wallet_);
   if (wltSingle == nullptr) {
      LOGERR << "WalletContainer::changePassphrase: unexpected wallet type";
      throw std::runtime_error(
         "WalletContainer::changePassphrase: unexpected wallet type");
   }

   if (isPriv) {
      wltSingle->changePrivateKeyPassphrase(unlockLbd, setLbd);
   } else {
      wltSingle->changeControlPassphrase(setLbd, unlockLbd);
   }
}

////////////////////////////////////////////////////////////////////////////////
void WalletContainer::eraseFromDisk()
{
   auto wltPtr = move(wallet_);
   Wallets::AssetWallet::eraseFromDisk(wltPtr.get());
   wltPtr.reset();
}

////////////////////////////////////////////////////////////////////////////////
void WalletContainer::setComment(const std::string& key, const std::string& val)
{
   auto keyBd = BinaryData::fromString(key);
   wallet_->setComment(keyBd, val);
}

////////////////////////////////////////////////////////////////////////////////
void WalletContainer::setLabels(const std::string& title, const std::string& desc)
{
   wallet_->setLabel(title);
   wallet_->setDescription(desc);
}

////////////////////////////////////////////////////////////////////////////////
void WalletContainer::extendAddressChain(unsigned count,
   const std::function<void(int)>& progFunc)
{
   wallet_->extendPublicChain(accountId_, count, progFunc);
}

////
void WalletContainer::extendAddressChainToIndex(unsigned count)
{
   wallet_->extendPublicChainToIndex(accountId_, count);
}

////////////////////////////////////////////////////////////////////////////////
bool WalletContainer::hasScrAddr(const BinaryData& addr) const
{
   return wallet_->hasScrAddr(addr, accountId_);
}

////////////////////////////////////////////////////////////////////////////////
bool WalletContainer::hasAddress(const std::string& addr) const
{
   return wallet_->hasAddrStr(addr, accountId_);
}

////////////////////////////////////////////////////////////////////////////////
const Wallets::EncryptionKeyId& WalletContainer::getDefaultEncryptionKeyId() const
{
   return wallet_->getDefaultEncryptionKeyId();
}

////////////////////////////////////////////////////////////////////////////////
std::filesystem::path WalletContainer::forkWatchingOnly(
   const Passphrase::SetNew& ctrlPass)
{
   auto wltSingle = std::dynamic_pointer_cast<Wallets::AssetWallet_Single>(wallet_);
   if (wltSingle == nullptr) {
      throw std::runtime_error("unexpected wallet type");
   }
   auto wpd = Wallets::AssetWallet_Single::exportPublicData(wltSingle);
   return Wallets::AssetWallet_Single::forkWatchingOnly(wpd, ctrlPass);
}

////////////////////////////////////////////////////////////////////////////////
std::vector<UTXO> WalletContainer::getUTXOs(Types::Amount val, bool zc, bool rbf)
{
   return cache_->getUTXOs(val, zc, rbf,
      [this](const Types::ScrAddr& scrAddr)->bool
      { return this->hasScrAddr(scrAddr); }
   );
}

////////
const std::map<Types::TxIOKey, TxIOPair> WalletContainer::getTxioMap() const
{
   //the callers hold the cache lock
   if (chainDataMain_ == nullptr || chainDataZC_ == nullptr) {
      return {};
   }

   auto txioMap = chainDataMain_->txioMap;
   for (const auto& txioPair : chainDataZC_->txioMap) {
      auto iter = txioMap.emplace(txioPair);
      if (!iter.second) {
         iter.first->second.merge(txioPair.second);
      }
   }
   return txioMap;
}

void WalletContainer::resolveTxios(uint32_t fromHeight)
{
   //ChainData reads the dbCache too
   ReentrantLock lock(cache_.get());
   auto result = cache_->resolve(
      [this](const Types::ScrAddr& scrAddr)->bool
      { return this->hasScrAddr(scrAddr); },
      fromHeight
   );
   chainDataMain_ = std::make_unique<ChainData>(result);
}

void WalletContainer::resolveZcTxios()
{
   ReentrantLock lock(cache_.get());
   auto result = cache_->resolveZC(
      [this](const Types::ScrAddr& scrAddr)->bool
      { return this->hasScrAddr(scrAddr); }
   );
   chainDataZC_ = std::make_unique<ChainData>(result);
}
