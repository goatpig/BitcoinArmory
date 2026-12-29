////////////////////////////////////////////////////////////////////////////////
//                                                                            //
//  Copyright (C) 2019-2026, goatpig                                          //
//  Distributed under the MIT license                                         //
//  See LICENSE-MIT or https://opensource.org/licenses/MIT                    //
//                                                                            //
////////////////////////////////////////////////////////////////////////////////

#include <cstring>
#include <filesystem>
#include <fstream>

#include <Utils/BtcUtils.h>
#include <Utils/DBUtils.h>
#include <Utils/FileUtils.h>
#include <Utils/Cryptography.h>
#include "WalletFileInterface.h"
#include "WalletHeader.h"
#include "DecryptedDataContainer.h"
#include "Seeds/Seeds.h"
#include "KDF.h"

using namespace Armory::Seeds;
using namespace Armory::Wallets::IO;
using namespace Armory::Wallets::Encryption;

#define COMPACT_FILE_SWAP_NAME "swapOld"
#define COMPACT_FILE_COPY_NAME "compactCopy"
#define COMPACT_FILE_FOLDER    "_delete_me"

namespace
{
   Cryptography::PRNG::Fortuna fortuna;

   /////////////////////////////////////////////////////////////////////////////
   bool isCutShort(const std::filesystem::path& path)
   {
      /*
      LMDB maps the file and trusts its meta page, reading a page that is past
      the end of the file kills the process with a SIGBUS.

      The size alone doesn't tell: LMDB doesn't write the pages a transaction
      added and freed, so a good file can miss a few at its end. When it's
      short, go over the pages in use and look for one that isn't there.

      This is the layout from mdb.c, page numbers are size_t:
       - page: number, 2 bytes, flags(2), end of node offsets(2), 2 bytes
       - meta: magic(4), version(4), address, map size, free db, main db,
               last page, txn id
       - db:   page size(4), flags(2), depth(2), 4 counters, root page
       - node: data size or child page(4), flags(2), key size(2), key, data
      */
      constexpr size_t word = sizeof(size_t);
      constexpr size_t pageHeader = word + 8;
      constexpr size_t freeDb = pageHeader + 8 + word * 2;
      constexpr size_t dbSize = 8 + word * 5;
      constexpr size_t rootPos = 8 + word * 4;
      constexpr size_t lastPagePos = freeDb + dbSize * 2;

      std::ifstream file(path, std::ios::binary);
      std::vector<char> page(lastPagePos + word * 2);
      auto load = [&file, &page](size_t pos)->bool
      {
         file.seekg(pos);
         return (bool)file.read(page.data(), page.size());
      };
      auto get = [&page]<typename T>(size_t pos, T val)->T
      {
         if (pos + sizeof(T) > page.size()) {
            throw WalletInterfaceException("invalid page in wallet file");
         }
         std::memcpy(&val, page.data() + pos, sizeof(T));
         return val;
      };

      //2 meta pages, the one with the highest txn id is in use
      size_t pageSize = 0, lastPage = 0, txnId = 0;
      std::vector<size_t> toVisit;
      for (unsigned i = 0; i < 2; i++) {
         if (!load(i * pageSize) || get(pageHeader, 0U) != 0xBEEFC0DEU) {
            //new file or not from LMDB, mdb_env_open deals with these
            return false;
         }
         if (i == 0 || get(lastPagePos + word, txnId) > txnId) {
            lastPage = get(lastPagePos, lastPage);
            txnId = get(lastPagePos + word, txnId);
            toVisit = {
               get(freeDb + rootPos, size_t{}),
               get(freeDb + dbSize + rootPos, size_t{})
            };
         }
         pageSize = get(freeDb, 0U);
      }

      //LMDB pages are 64kB at most
      if (pageSize < page.size() || pageSize > 0x10000) {
         return false;
      }
      const size_t pageCount = std::filesystem::file_size(path) / pageSize;
      if (lastPage < pageCount) {
         return false;
      }

      page.resize(pageSize);
      size_t visited = 0;
      while (!toVisit.empty()) {
         auto pageId = toVisit.back();
         toVisit.pop_back();
         if (pageId == SIZE_MAX) {
            //empty db
            continue;
         }
         if (pageId >= pageCount || ++visited > pageCount ||
            !load(pageId * pageSize)) {
            return true;
         }

         bool isBranch = get(word + 2, uint16_t{}) & 1;
         size_t nodesEnd = get(word + 4, uint16_t{});
         for (size_t i = pageHeader; i < nodesEnd; i += 2) {
            size_t node = get(i, uint16_t{});
            size_t value = get(node, uint32_t{});
            size_t flags = get(node + 4, uint16_t{});
            size_t data = node + 8 + get(node + 6, uint16_t{});

            if (isBranch) {
               //the flags are the high bits of the child page, on 64 bits
               toVisit.emplace_back(
                  word == 8 ? value | (uint64_t)flags << 32 : value);
            } else if (flags & 1) {
               //large value, in its own run of pages
               size_t first = get(data, size_t{});
               size_t count = (pageHeader - 1 + value) / pageSize + 1;
               if (first >= pageCount || count > pageCount - first) {
                  return true;
               }
            } else if (flags & 2) {
               //named db
               toVisit.emplace_back(get(data + rootPos, size_t{}));
            }
         }
      }
      return false;
   }
}

////////////////////////////////////////////////////////////////////////////////
// WalletDBInterface
WalletDBInterface::WalletDBInterface()
{}

WalletDBInterface::~WalletDBInterface()
{
   shutdown();
}

////////
void WalletDBInterface::createEnv(const CreateFileParams& params)
{
   auto lock = std::unique_lock<std::mutex>(setupMutex_);
   if (dbEnv_ != nullptr) {
      return;
   }
   path_ = params.filePath;
   dbCount_ = 2;

   //open env for control and meta dbs
   openDbEnv(false);

   //init control db
   setupControlDB(params);
   setDbCount(3, false);
}

void WalletDBInterface::setupEnv(const ReadOnlyFileParams& params)
{
   auto lock = std::unique_lock<std::mutex>(setupMutex_);
   if (dbEnv_ == nullptr) {
      path_ = params.filePath;
      dbCount_ = 2;

      if (isCutShort(path_)) {
         LOGERR << "this wallet file is cut short, can't load it: "
            << path_.string();
         throw WalletInterfaceException("wallet file is cut short");
      }

      //open env for control and meta dbs
      openDbEnv(true);
   }

   //open control db
   openControlDb();

   //get control header
   std::shared_ptr<WalletHeader_Control> controlHeader;
   controlHeader = std::dynamic_pointer_cast<WalletHeader_Control>(
      loadControlHeader());
   if (controlHeader == nullptr) {
      throw WalletException("invalid control header");
   }

   //load control decrypted data container
   loadDataContainer(controlHeader);

   //load control seed
   loadSeed(controlHeader);

   /*
   The passphrase prompt will be called a 3rd time out of 3 in this
   scope to decrypt the control seed and generate the encrypted
   header DB.
   */

   //decrypt control seed
   auto controLock = lockControlContainer(params.unlockFunc);
   auto& rootEncrKey = decryptedData_->getClearTextAssetData(
      controlSeed_.get());

   //load wallet header db
   {
      auto headrPtr = std::make_shared<WalletHeader_Control>();
      headrPtr->walletID_ = WALLETHEADER_DBNAME;
      headrPtr->controlSalt_ = controlHeader->controlSalt_;
      encryptionVersion_ = headrPtr->encryptionVersion_;
      openDB(headrPtr, rootEncrKey, encryptionVersion_);
   }

   //load wallet header objects
   loadHeaders();

   //set new db count;
   setDbCount(headerMap_.size() + 2, false);

   //open all dbs listed in header map
   for (auto& headerPtr : headerMap_) {
      openDB(headerPtr.second, rootEncrKey, encryptionVersion_);
   }
}

////////
BinaryDataRef WalletDBInterface::getDataRefForKey(
   DBIfaceTransaction* tx, const BinaryData& key)
{
   /** The reference lifetime is tied to the db tx lifetime. The caller has to
   maintain the tx for as long as the data ref needs to be valid **/

   auto ref = tx->getDataRef(key);
   if (ref.empty()) {
      throw NoEntryInWalletException();
   }
   return DBUtils::getDataRefForPacket(ref);
}

////////
void WalletDBInterface::loadHeaders()
{
   auto tx = beginReadTransaction(WALLETHEADER_DBNAME);
   auto dbIter = tx->getIterator();

   BinaryWriter bwKey;
   bwKey.put_uint8_t(WALLETHEADER_PREFIX);
   dbIter->seek(bwKey.getDataRef());

   while (dbIter->isValid()) {
      auto iterkey = dbIter->key();
      auto itervalue = dbIter->value();

      //check value's advertized size is packet size and strip it
      BinaryRefReader brrVal(itervalue);
      auto valsize = brrVal.get_var_int();
      if (valsize != brrVal.getSizeRemaining()) {
         throw WalletInterfaceException("entry val size mismatch");
      }

      try {
         auto headerPtr = WalletHeader::deserialize(
            iterkey, brrVal.get_BinaryDataRef(brrVal.getSizeRemaining()));

         if (headerPtr->shouldLoad()) {
            headerMap_.emplace(headerPtr->getWalletID(), headerPtr);
         }
      } catch (const std::exception& e) {
         LOGERR << e.what();
         break;
      }

      dbIter->advance();
   }
}

std::shared_ptr<WalletHeader> WalletDBInterface::loadControlHeader()
{
   //grab meta object
   BinaryWriter bw;
   bw.put_uint8_t(WALLETHEADER_PREFIX);
   bw.put_String(CONTROL_DB_NAME.data());
   auto& headerKey = bw.getData();

   auto tx = beginReadTransaction(CONTROL_DB_NAME.data());
   auto headerVal = getDataRefForKey(tx.get(), headerKey);
   if (headerVal.empty()) {
      throw WalletInterfaceException("missing control db entry");
   }
   return WalletHeader::deserialize(headerKey, headerVal);
}

////////
void WalletDBInterface::openControlDb()
{
   if (controlDb_ != nullptr) {
      throw WalletInterfaceException("controlDb is not null");
   }
   controlDb_ = std::make_unique<LMDB::DB>();
   controlDb_->open(dbEnv_.get(), CONTROL_DB_NAME.data());
}


void WalletDBInterface::shutdown()
{
   auto lock = std::unique_lock<std::mutex>(setupMutex_);
   if (DBIfaceTransaction::hasTx()) {
      throw WalletInterfaceException("live transactions, cannot shutdown env");
   }

   if (controlDb_ != nullptr) {
      controlDb_->close();
      controlDb_.reset();
   }

   decryptedData_.reset();
   controlSeed_.reset();
   dbMap_.clear();

   if (dbEnv_ != nullptr) {
      dbEnv_->close();
      dbEnv_.reset();
   }

   dbCount_ = 0;
   path_.clear();
}


void WalletDBInterface::openDB(std::shared_ptr<WalletHeader> headerPtr,
   const SecureBinaryData& encrRootKey, unsigned encrVersion)
{
   auto dbName = headerPtr->getDbName();
   auto iter = dbMap_.find(dbName);
   if (iter != dbMap_.end()) {
      return;
   }

   //create db object
   auto dbiPtr = std::make_unique<DBInterface>(
      dbEnv_.get(), dbName, headerPtr->controlSalt_, encrVersion);

   /*
   Load all db entries in RAM. This call also decrypts the on disk data.
   */
   dbiPtr->loadAllEntries(encrRootKey);

   //insert in dbMap
   dbMap_.insert(make_pair(dbName, move(dbiPtr)));
}

////////
const std::filesystem::path& WalletDBInterface::getFilename() const
{
   if (dbEnv_ == nullptr) {
      throw WalletInterfaceException("null dbEnv");
   }
   return dbEnv_->getFilename();
}

////////
std::unique_ptr<DBIfaceTransaction> WalletDBInterface::beginWriteTransaction(
   const std::string_view& dbName)
{
   auto iter = dbMap_.find(dbName);
   if (iter == dbMap_.end()) {
      if (dbName == CONTROL_DB_NAME) {
         return std::make_unique<RawIfaceTransaction>(
            *dbEnv_, *controlDb_, true);
      }
      throw WalletInterfaceException("invalid db name");
   }
   return std::make_unique<WalletIfaceTransaction>(
      this, iter->second.get(), true);
}

std::unique_ptr<DBIfaceTransaction> WalletDBInterface::beginReadTransaction(
   const std::string_view& dbName)
{
   if (dbEnv_ == nullptr) {
      throw WalletInterfaceException("null env");
   }

   auto iter = dbMap_.find(dbName);
   if (iter == dbMap_.end()) {
      if (dbName == CONTROL_DB_NAME) {
         if (controlDb_ == nullptr) {
            throw WalletInterfaceException("null control db");
         }
         return std::make_unique<RawIfaceTransaction>(
            *dbEnv_, *controlDb_, false);
      }
      throw WalletInterfaceException("invalid db name");
   }
   return std::make_unique<WalletIfaceTransaction>(
      this, iter->second.get(), false);
}

////////
void WalletDBInterface::loadDataContainer(
   std::shared_ptr<WalletHeader> headerPtr)
{
   //grab decrypted data object
   auto getWriteTx = [this](const std::string& name)
   ->std::unique_ptr<DBIfaceTransaction>
   {
      return this->beginWriteTransaction(name);
   };

   decryptedData_ = std::make_unique<DecryptedDataContainer>(
      getWriteTx, headerPtr->getDbName(),
      headerPtr->getDefaultEncryptionKey(),
      headerPtr->getDefaultEncryptionKeyId(),
      headerPtr->defaultKdfId_, headerPtr->masterEncryptionKeyId_);

   auto readTx = beginReadTransaction(headerPtr->getDbName());
   decryptedData_->readFromDisk(move(readTx));
}

void WalletDBInterface::loadSeed(std::shared_ptr<WalletHeader> headerPtr)
{
   auto tx = beginReadTransaction(headerPtr->getDbName());

   BinaryWriter bwKey;
   bwKey.put_uint32_t(WALLET_SEED_KEY);
   auto rootAssetRef = getDataRefForKey(tx.get(), bwKey.getData());

   controlSeed_ = EncryptedSeed::deserialize(rootAssetRef);
   if (controlSeed_ == nullptr) {
      throw WalletException("failed to deser wallet seed");
   }
}

////////
MasterKeyStruct WalletDBInterface::initWalletHeaderObject(
   std::shared_ptr<WalletHeader> headerPtr,
   Passphrase::PassAndParams& params)
{
   /*
   Setup master and top encryption key.

   - The master encryption key encrypts entries in the wallet.

   - The top encryption key encrypts the master encryption key.
     If a user passphrase is provided, it is used to generate the top encryption
     key. Otherwise the default encryption key is used.

   - The default encryption key is 32 byte RNG value written in clear text on
     disk. Its purpose is to prevent divergence in implemenation between
     encrypted and unencrypted wallets.
   */

   //generate master encryption key, do not apply a kdf
   auto passthroughKdf = std::make_shared<KeyDerivationFunction_Passthrough>();
   auto masterKeySBD = Cryptography::PRNG::generateRandomStrong(32);
   MasterKeyStruct mks;
   mks.decryptedMasterKey_ = std::make_shared<ClearTextEncryptionKey>(masterKeySBD);
   mks.decryptedMasterKey_->deriveKey(passthroughKdf);
   auto masterEncryptionKeyId = mks.decryptedMasterKey_->getId(passthroughKdf->getId());

   /*
   setup master key kdf even if we end up not using it, user may
   add a passphrase later
   */
   mks.kdf_ = std::make_shared<KeyDerivationFunction_Romix>(
      params.unlockMs, params.memTargetMB);
   headerPtr->defaultKdfId_ = mks.kdf_->getId();

   /*
   create cipher, tie it to master encryption key
   */
   mks.cipher_ = std::make_unique<Cipher_AES>(
      passthroughKdf->getId(),
      masterEncryptionKeyId
   );

   /*
   setup default encryption key, only ever used if no user passphrase is provided
   */
   headerPtr->defaultEncryptionKey_ =
      Cryptography::PRNG::generateRandomStrong(32);

   //build clear key object from const reference cause ctor moves the key in
   auto defaultKey = headerPtr->getDefaultEncryptionKey();
   auto defaultEncryptionKeyPtr = std::make_unique<ClearTextEncryptionKey>(defaultKey);

   //do not apply a kdf
   defaultEncryptionKeyPtr->deriveKey(passthroughKdf);
   headerPtr->defaultEncryptionKeyId_ = defaultEncryptionKeyPtr->getId(
      passthroughKdf->getId());

   /*
   encrypt master encryption key with passphrase if present, otherwise use
   default key
   */
   if (!params.passphrase.empty()) {
      //create encryption key from passphrase and kdf
      auto topEncryptionKey = std::make_unique<ClearTextEncryptionKey>(
         params.passphrase);
      topEncryptionKey->deriveKey(mks.kdf_);
      auto topEncryptionKeyId = topEncryptionKey->getId(mks.kdf_->getId());

      //create cipher for key and kdf ids
      auto masterKeyCipher = std::make_unique<Cipher_AES>(
         mks.kdf_->getId(),
         topEncryptionKeyId
      );

      //encrypt the master key
      auto encrMasterKey = masterKeyCipher->encrypt(
         topEncryptionKey.get(), mks.kdf_->getId(),
         mks.decryptedMasterKey_.get());

      //create encryption key object
      mks.masterKey_ = std::make_shared<EncryptionKey>(
         masterEncryptionKeyId,
         encrMasterKey,
         std::move(masterKeyCipher)
      );

      //set the ids in header
      headerPtr->masterEncryptionKeyId_ = mks.masterKey_->getId();
   } else {
      /*
      No passphrase was provided, use the default key instead to encrypt the
      master key. This has no real effect on the key but it avoids a big
      deviation in implementation.
      */

      //create copy of master key struct cipher to cycle the IV
      auto masterKeyCipher = mks.cipher_->getCopy(
         headerPtr->defaultEncryptionKeyId_);

      //encrypt the master key
      auto encrMasterKey = masterKeyCipher->encrypt(
         defaultEncryptionKeyPtr.get(), passthroughKdf->getId(),
         mks.decryptedMasterKey_.get());

      //create encryption key object
      mks.masterKey_ = std::make_shared<EncryptionKey>(
         masterEncryptionKeyId,
         encrMasterKey,
         std::move(masterKeyCipher)
      );

      //set the ids in header
      headerPtr->masterEncryptionKeyId_ = mks.masterKey_->getId();
   }

   /*
   setup control salt
   */
   headerPtr->controlSalt_ = Cryptography::PRNG::generateRandomStrong(32);
   return mks;
}

////////
std::shared_ptr<WalletHeader_Control> WalletDBInterface::setupControlDB(
   const CreateFileParams& params)
{
   openControlDb();

   //create control meta object
   auto headerPtr = std::make_shared<WalletHeader_Control>();
   headerPtr->walletID_ = CONTROL_DB_NAME;
   MasterKeyStruct keyStruct;
   try {
      auto paramsCopy = params.setCtrlPassObj.get();
      keyStruct = std::move(initWalletHeaderObject(headerPtr, paramsCopy));
   } catch (const std::exception&) {
      LOGWARN << "No control passphrase provided!";
      LOGWARN << "The public data in this wallet will not be encrypted";
      Passphrase::PassAndParams defaultParams{250ms, 0, {}};
      keyStruct = std::move(initWalletHeaderObject(headerPtr, defaultParams));
   }

   //setup controlDB decrypted data container
   auto decryptedData = std::make_shared<DecryptedDataContainer>(
      nullptr, CONTROL_DB_NAME.data(),
      headerPtr->defaultEncryptionKey_,
      headerPtr->defaultEncryptionKeyId_,
      headerPtr->defaultKdfId_,
      headerPtr->masterEncryptionKeyId_);
   decryptedData->addEncryptionKey(keyStruct.masterKey_);
   if (keyStruct.kdf_) {
      decryptedData->addKdf(keyStruct.kdf_);
   }

   /*
   The lambda will be called to trigger the encryption of the control seed.
   This will be the second out of 3 calls to the passphrase lambda during
   wallet creation.
   */
   {
      //create encrypted seed object
      auto lock = decryptedData->lockContainer(
         params.setCtrlPassObj.getUnlockFunc());
      auto seed = Cryptography::PRNG::generateRandomStrong(32);

      auto cipherCopy = keyStruct.cipher_->getCopy();
      auto cipherText = decryptedData->encryptData(cipherCopy.get(), seed);
      auto cipherData = std::make_unique<CipherData>(
         cipherText, std::move(cipherCopy));
      auto encrSeed = std::make_shared<EncryptedSeed>(
         std::move(cipherData), SeedType::Raw);

      //write seed to disk
      auto tx = beginWriteTransaction(CONTROL_DB_NAME.data());

      BinaryWriter seedKey;
      seedKey.put_uint32_t(WALLET_SEED_KEY);
      auto seedVal = encrSeed->serialize();
      tx->insert(seedKey.getData(), seedVal);

      //write meta ptr to disk
      auto metaKey = headerPtr->getDbKey();
      auto metaVal = headerPtr->serialize();
      tx->insert(metaKey, metaVal);

      //write decrypted data container to disk
      decryptedData->updateOnDisk(std::move(tx));
   }
   return headerPtr;
}

////////
void WalletDBInterface::putHeader(std::shared_ptr<WalletHeader> headerPtr)
{
   auto key = headerPtr->getDbKey();
   auto val = headerPtr->serialize();

   auto tx = beginWriteTransaction(WALLETHEADER_DBNAME);
   tx->insert(key, val);
}

void WalletDBInterface::addHeader(std::shared_ptr<WalletHeader> headerPtr)
{
   auto lock = std::unique_lock<std::mutex>(setupMutex_);

   auto iter = headerMap_.find(headerPtr->walletID_);
   if (iter != headerMap_.end()) {
      throw WalletInterfaceException("header already in map");
   }
   if (dbMap_.size() + 2 > dbCount_) {
      throw WalletInterfaceException("dbCount is too low");
   }

   auto dbName = headerPtr->getDbName();
   if (dbName.empty()) {
      throw WalletInterfaceException("empty dbname");
   }

   const auto& rootEncrKey =
      decryptedData_->getClearTextAssetData(controlSeed_.get());
   auto dbiPtr = std::make_unique<DBInterface>(
      dbEnv_.get(), dbName, headerPtr->controlSalt_, encryptionVersion_);
   dbiPtr->loadAllEntries(rootEncrKey);

   putHeader(headerPtr);
   dbMap_.emplace(dbName, std::move(dbiPtr));
   headerMap_.emplace(headerPtr->walletID_, headerPtr);
}

std::shared_ptr<WalletHeader> WalletDBInterface::getWalletHeader(
   const std::string& name) const
{
   auto iter = headerMap_.find(name);
   if (iter == headerMap_.end())
      throw WalletException("missing main wallet header");
   return iter->second;
}

const std::map<std::string, std::shared_ptr<WalletHeader>>&
WalletDBInterface::getHeaderMap() const
{
   return headerMap_;
}

////////
unsigned WalletDBInterface::getDbCount() const
{
   auto lock = std::unique_lock<std::mutex>(setupMutex_);
   return headerMap_.size();
}

unsigned WalletDBInterface::getFreeDbCount() const
{
   auto lock = std::unique_lock<std::mutex>(setupMutex_);
   auto count = headerMap_.size() + 2;
   if (count >= dbCount_) {
      return 0;
   }
   return dbCount_ - count;
}

void WalletDBInterface::setDbCount(unsigned count)
{
   //add 2 for the control and headers db
   setDbCount(count + 2, true);
}

void WalletDBInterface::setDbCount(unsigned count, bool doLock)
{
   if (DBIfaceTransaction::hasTx()) {
      throw WalletInterfaceException(
         "live transactions, cannot change dbCount");
   }

   if (count <= dbCount_) {
      return;
   }

   auto lock = std::unique_lock<std::mutex>(setupMutex_, std::defer_lock);
   if (doLock) {
      lock.lock();
   }

   //close env
   closeEnv();

   //reopen with new dbCount
   dbCount_ = count;
   openEnv();
}

////////
void WalletDBInterface::openDbEnv(bool fileExists)
{
   if (FileUtils::pathExists(path_, 0) != fileExists) {
      if (!fileExists) {
         throw WalletInterfaceException(
            "[openEnv] trying to create a file that already exists: " +
            path_.string());
      } else {
         throw WalletInterfaceException(
            "[openEnv] trying to read a file that does not exists");
      }
   }

   if (dbEnv_ != nullptr) {
      throw WalletInterfaceException("[openEnv] dbEnv already instantiated");
   }
   dbEnv_ = std::make_unique<LMDB::Env>(dbCount_);
   dbEnv_->open(path_, MDB_NOTLS);
   dbEnv_->setMapSize(100*1024*1024ULL);
}

void WalletDBInterface::openEnv()
{
   openDbEnv(true);
   for (auto& dbPtr : dbMap_) {
      dbPtr.second->reset(dbEnv_.get());
   }
}

void WalletDBInterface::closeEnv()
{
   if (controlDb_ != nullptr) {
      controlDb_->close();
      controlDb_.reset();
   }

   for (auto& dbPtr : dbMap_) {
      dbPtr.second->close();
   }

   dbEnv_->close();
   dbEnv_.reset();
}

////////
SingleLock WalletDBInterface::lockControlContainer(
   const Passphrase::UnlockFunc& passLbd)
{
   return decryptedData_->lockContainer(passLbd);
}

////////
void WalletDBInterface::changeControlPassphrase(
   Passphrase::SetNew& newPassObj,
   const Passphrase::UnlockFunc& passLbd)
{
   try {
      openControlDb();
      /*
      No need to set the control db after opening it, decryptedData_ is
      instantiated with the db's shared_ptr, which is not cleaned up
      after the controldb is shut down.
      */
   } catch (const WalletInterfaceException&) {
      //control db is already opened, nothing to do
   }

   //hold tx write mutex until the file is compacted
   std::unique_lock<std::recursive_mutex> lock(DBIfaceTransaction::writeMutex_);

   //set the lambda to unlock the control encryption key

   //grab the encryption key
   const auto& masterKeyId = decryptedData_->getMasterEncryptionKeyId();

   /*
   TODO: update this comment, make sure the default kdf is used in doubt

   To change a passphrase, we need to tell container which kdf the old
   passphrase was derived with (so that it can decrypt the key) and which
   kdf we want to derive the new passphrase with.

   For the control db, a kdf is generated at creation, but it is not necessarely
   in use, as often users leave the db unencrypted. An unencrypted db uses the
   default encryption key, which has no kdf applied.
   We want to guarantee a kdf is applied to the new passphrase, so we cannot
   blindly pass the kdf used for the current passphrase. We will use the default
   kdf instead, until code is introduced to change that kdf too.
   */
   decryptedData_->encryptEncryptionKey(masterKeyId, passLbd, newPassObj);

   //cleanup deleted data placeholders
   compactFile();
}

void WalletDBInterface::eraseControlPassphrase(
   const Passphrase::UnlockFunc& passLbd)
{
   try {
      openControlDb();

      /*
      No need to set the control db after opening it, decryptedData_ is
      instantiated with the db's shared_ptr, which is not cleaned up
      after the controldb is shut down.
      */
   } catch (const WalletInterfaceException&) {
      //control db is already opened, nothing to do
   }

   //hold tx write mutex until the file is compacted
   std::unique_lock<std::recursive_mutex> lock(DBIfaceTransaction::writeMutex_);

   //erase the passphrase
   const auto& masterKeyId = decryptedData_->getMasterEncryptionKeyId();
   const auto& kdfId = decryptedData_->getDefaultKdfId();
   decryptedData_->eraseEncryptionKey(masterKeyId, kdfId, passLbd);

   //wipe the db
   compactFile();
}

////////
void WalletDBInterface::compactFile()
{
   /*
   To wipe this file of its deleted entries, we perform a LMDB compact copy
   of the dbEnv, which will skip free/loose data pages and only copy the
   currently valid data in the db. We then swap files and delete the
   original.
   */

   //lock the write mutex before alterning the underlying file
   std::unique_lock<std::recursive_mutex> lock(DBIfaceTransaction::writeMutex_);

   //create copy name
   auto fullDbPath = getFilename();
   auto swapFolder = std::filesystem::path(fullDbPath).replace_filename(
      COMPACT_FILE_FOLDER);
   if (!FileUtils::pathExists(swapFolder, 0)) {
      if (!std::filesystem::create_directory(swapFolder)) {
         throw WalletInterfaceException("could not create wallet swap folder");
      }
   }

   std::filesystem::path copyName;
   while (true) {
      auto fullpath = swapFolder / std::filesystem::path(std::format(
         "{}-{}", COMPACT_FILE_COPY_NAME, fortuna.generateRandom(6).toHexStr()
      ));
      if (!FileUtils::pathExists(fullpath, 0)) {
         copyName = fullpath;
         break;
      }
   }

   //copy
   dbEnv_->compactCopy(copyName);

   //close current env
   closeEnv();

   //swap files
   std::filesystem::path swapPath;
   while (true) {
      auto fullpath = swapFolder / std::filesystem::path(std::format(
         "{}-{}", COMPACT_FILE_SWAP_NAME, fortuna.generateRandom(6).toHexStr()
      ));
      if (FileUtils::pathExists(fullpath, 0)) {
         continue;
      }
      swapPath = fullpath;

      /*
      Hard link the old file to swap, then replace the wallet path with the
      copy in a single rename, so a process crash can't leave the path empty.
      Fall back to moving the old file if the link fails (FAT/exFAT).
      Entries in swap may be links to the live file: unlink them, don't wipe.
      */
      bool linked = false;
      bool moved = false;
      try {
         std::error_code ec;
         std::filesystem::create_hard_link(fullDbPath, swapPath, ec);
         if (!ec) {
            linked = true;
         } else {
            std::filesystem::rename(fullDbPath, swapPath);
            moved = true;
         }
         std::filesystem::rename(copyName, fullDbPath);
      } catch (const std::filesystem::filesystem_error& e) {
         std::error_code ec;
         if (linked) {
            LOGWARN << std::format(
               "compactFile file swap via hardlink failed with error: \"{}\"",
               e.what());
            //old file is still in place, drop the link (do not wipe it!)
            std::filesystem::remove(swapPath, ec);
         } else if (moved) {
            //put the old file back
            LOGWARN << std::format(
               "compactFile file swap via move failed with error: \"{}\"",
               e.what());
            std::filesystem::rename(swapPath, fullDbPath, ec);
         }
         if (FileUtils::pathExists(fullDbPath, 0)) {
            //nothing was swapped, reopen the old file and drop the copy
            openEnv();
            try {
               wipeAndDeleteFile(copyName);
            } catch (const std::exception&) {
               LOGWARN << "failed to delete the compacted copy";
            }
         }
         throw WalletInterfaceException(
            "failed to swap file during wipe operation");
      }
      break;
   }

   //reset dbEnv to new file
   openEnv();

   //wipe old file
   wipeAndDeleteFile(swapPath);

   //TODO: lock sharing rights on wallet files
}

////////
void WalletDBInterface::wipeAndDeleteFile(const std::filesystem::path& path)
{
   if (path.empty()) {
      return;
   }

   {
      FileUtils::FileMap fileMap(path, true);
      memset(fileMap.ptr(), 0, fileMap.size());

      //get the zeros to the disk before the file is removed
      if (!fileMap.sync()) {
         LOGWARN << "failed to sync the wiped file";
      }
   }

   if (!std::filesystem::remove(path)) {
      throw WalletInterfaceException(
         "failed to delete file during wipe operation");
   }
}

void WalletDBInterface::eraseFromDisk()
{
   auto pathCopy = path_;
   shutdown();

   wipeAndDeleteFile(pathCopy);
}

////////////////////////////////////////////////////////////////////////////////
// WalletIfaceIterator
WalletIfaceIterator::WalletIfaceIterator(const WalletIfaceTransaction* tx) :
   txPtr_(tx)
{
   if (tx == nullptr) {
      throw WalletInterfaceException("null tx");
   }
   iterator_ = tx->dataMapPtr_->dataMap_.begin();
}

////////
bool WalletIfaceIterator::isValid() const
{
   return iterator_ != txPtr_->dataMapPtr_->dataMap_.end();
}

void WalletIfaceIterator::seek(const BinaryDataRef& key)
{
   iterator_ = txPtr_->dataMapPtr_->dataMap_.lower_bound(key);
}

void WalletIfaceIterator::advance()
{
   ++iterator_;
}

BinaryDataRef WalletIfaceIterator::key() const
{
   return iterator_->first.getRef();
}

BinaryDataRef WalletIfaceIterator::value() const
{
   return iterator_->second.getRef();
}

////////////////////////////////////////////////////////////////////////////////
// WalletIfaceTransaction
WalletIfaceTransaction::WalletIfaceTransaction(
   WalletDBInterface* ifacePtr, DBInterface* dbPtr, bool mode) :
   DBIfaceTransaction(), ifacePtr_(ifacePtr), dbPtr_(dbPtr), commit_(mode)
{
   if (!insertTx(this)) {
      throw WalletInterfaceException("failed to create db tx");
   }
}

WalletIfaceTransaction::~WalletIfaceTransaction() noexcept(false)
{
   closeTx();
}

////////
const std::string& WalletIfaceTransaction::getDbName() const
{
   return dbPtr_->getName();
}

////////
void WalletIfaceTransaction::closeTx()
{
   std::unique_ptr<LMDB::Transaction> tx;
   std::unique_ptr<std::unique_lock<std::recursive_mutex>> writeTxLock = nullptr;

   {
      auto lock = std::unique_lock<std::mutex>(txMutex_);
      writeTxLock = std::move(eraseTx(this));
      if (writeTxLock == nullptr || !commit_) {
         return;
      }
      tx = std::make_unique<LMDB::Transaction>(
         dbPtr_->dbEnv_, dbPtr_->db_.dbi(), LMDB::Mode::ReadWrite);
   }

   auto dataMapCopy = std::make_shared<IfaceDataMap>(*dataMapPtr_);
   bool needsWiped = false;

   //this is the top tx, need to commit all this data to the db object
   for (unsigned i=0; i < insertVec_.size(); i++) {
      auto dataPtr = insertVec_[i];

      //is this operation the last for this data key?
      auto effectIter = keyToDataMap_.find(dataPtr->key_);
      if (effectIter == keyToDataMap_.end()) {
         throw WalletInterfaceException(
            "insert operation is not mapped to data key!");
      }

      //skip if this isn't the last effect
      if (i != effectIter->second) {
         continue;
      }

      BinaryData dbKey;
      auto keyExists = dataMapCopy->resolveDataKey(dataPtr->key_, dbKey);
      if (keyExists) {
         //erase the key
         LMDB::DataRef carKey(dbKey.getSize(), dbKey.getPtr());
         tx->erase(carKey);
         needsWiped = true;

         //create erasure place holder packet
         BinaryWriter erasedBw;
         erasedBw.put_String("erased");
         erasedBw.put_var_int(dbKey.getSize());
         erasedBw.put_BinaryData(dbKey);

         //get new key
         dbKey = dataMapCopy->getNewDbKey();

         //commit erasure packet
         auto dbVal = DBInterface::createDataPacket(
            dbKey, BinaryData(), erasedBw.getData(),
            dbPtr_->encrPubKey_, dbPtr_->macKey_, dbPtr_->encrVersion_);

         LMDB::DataRef carData(dbVal.getSize(), dbVal.getPtr());
         LMDB::DataRef carKey2(dbKey.getSize(), dbKey.getPtr());
         tx->insert(carKey2, carData);

         //move on to next piece of data if there is nothing to write
         if (!dataPtr->write_) {
            //update dataKeyToDbKey
            dataMapCopy->dataKeyToDbKey_.erase(dataPtr->key_);
            continue;
         }

         //grab a fresh key for the follow up write
         dbKey = dataMapCopy->getNewDbKey();
      }

      //sanity check
      if (!dataPtr->write_) {
         throw WalletInterfaceException("key marked for deletion when it does not exist");
      }

      //update dataKeyToDbKey
      dataMapCopy->dataKeyToDbKey_[dataPtr->key_] = dbKey;

      //bundle key and val together, key by dbkey
      auto dbVal = DBInterface::createDataPacket(
         dbKey, dataPtr->key_, dataPtr->value_,
         dbPtr_->encrPubKey_, dbPtr_->macKey_, dbPtr_->encrVersion_);

      LMDB::DataRef carKey(dbKey.getSize(), dbKey.getPtr());
      LMDB::DataRef carVal(dbVal.getSize(), dbVal.getPtr());
      tx->insert(carKey, carVal);
   }

   //update db data map
   dataMapCopy->update(insertVec_);

   //swap in the data struct
   dbPtr_->dataMapPtr_.store(
      dataMapCopy, std::memory_order_release);

   if (!needsWiped) {
      return;
   }
   if (ifacePtr_ == nullptr) {
      return;
   }

   //close the write tx, we still hold the write mutex
   tx.reset();

   //wipe deleted entries from file
   ifacePtr_->compactFile();
}

bool WalletIfaceTransaction::insertTx(WalletIfaceTransaction* txPtr)
{
   if (txPtr == nullptr) {
      throw WalletInterfaceException("null tx ptr");
   }
   auto lock = std::unique_lock<std::mutex>(txMutex_);

   auto dbIter = dbMap_.find(txPtr->dbPtr_->getName());
   if (dbIter == dbMap_.end()) {
      auto structPtr = std::make_shared<DbTxStruct>();
      dbIter = dbMap_.emplace(txPtr->dbPtr_->getName(), structPtr).first;
   }

   auto& txStruct = dbIter->second;
   auto& txMap = txStruct->txMap_;

   //save tx by thread id
   auto thrId = std::this_thread::get_id();
   auto iter = txMap.find(thrId);
   if (iter != txMap.end()) {
      /*we already have a tx for this thread, we will nest the new one within it*/

      //make sure the commit type between parent and nested tx match
      if (iter->second->commit_ != txPtr->commit_) {
         return false;
      }
      //set lambdas
      txPtr->insertLbd_ = iter->second->insertLbd_;
      txPtr->eraseLbd_ = iter->second->eraseLbd_;
      txPtr->getDataLbd_ = iter->second->getDataLbd_;
      txPtr->dataMapPtr_ = iter->second->dataMapPtr_;

      //increment counter
      ++txStruct->txCount_;
      ++iter->second->counter_;
      return true;
   }

   //this is the parent tx, create the lambdas and setup the struct
   auto ptx = std::make_shared<ParentTx>();
   ptx->commit_ = txPtr->commit_;

   txMap.emplace(thrId, ptx);
   ++txStruct->txCount_;

   //release the dbMap lock
   lock.unlock();

   if (txPtr->commit_) {
      //write tx, lock db write mutex
      ptx->writeLock_ =
         std::make_unique<std::unique_lock<std::recursive_mutex>>(writeMutex_);

      auto insertLbd = [thrId, txPtr](const BinaryData& key, BothBinaryDatas& val)
      {
         if (thrId != std::this_thread::get_id()) {
            throw WalletInterfaceException("insert operation thread id mismatch");
         }
         auto dataPtr = std::make_shared<InsertData>();
         dataPtr->key_ = key;
         dataPtr->value_ = std::move(val);

         unsigned vecSize = txPtr->insertVec_.size();
         txPtr->insertVec_.emplace_back(dataPtr);

         /*
         Insert the index for this data object in the key map.
         Replace the index if it's already there as we want to track
         the final effect for each key.
         */
         auto insertPair = txPtr->keyToDataMap_.emplace(key, vecSize);
         if (!insertPair.second) {
            insertPair.first->second = vecSize;
         }
      };

      auto eraseLbd = [thrId, txPtr](const BinaryData& key)
      {
         if (thrId != std::this_thread::get_id()) {
            throw WalletInterfaceException("insert operation thread id mismatch");
         }
         auto dataPtr = std::make_shared<InsertData>();
         dataPtr->key_ = key;
         dataPtr->write_ = false; //set to false to signal deletion

         unsigned vecSize = txPtr->insertVec_.size();
         txPtr->insertVec_.emplace_back(dataPtr);

         auto insertPair = txPtr->keyToDataMap_.emplace(key, vecSize);
         if (!insertPair.second) {
            insertPair.first->second = vecSize;
         }
      };

      auto getDataLbd = [thrId, txPtr](const BinaryData& key)->
         const std::shared_ptr<InsertData>&
      {
         auto iter = txPtr->keyToDataMap_.find(key);
         if (iter == txPtr->keyToDataMap_.end()) {
            throw NoDataInDB();
         }
         return txPtr->insertVec_[iter->second];
      };

      txPtr->insertLbd_ = insertLbd;
      txPtr->eraseLbd_ = eraseLbd;
      txPtr->getDataLbd_ = getDataLbd;

      ptx->insertLbd_ = insertLbd;
      ptx->eraseLbd_ = eraseLbd;
      ptx->getDataLbd_ = getDataLbd;
   }

   ptx->dataMapPtr_ = txPtr->dbPtr_->dataMapPtr_.load(
      std::memory_order_acquire);
   txPtr->dataMapPtr_ = ptx->dataMapPtr_;
   return true;
}

std::unique_ptr<std::unique_lock<std::recursive_mutex>>
WalletIfaceTransaction::eraseTx(
   WalletIfaceTransaction* txPtr)
{
   if (txPtr == nullptr) {
      throw WalletInterfaceException("null tx ptr");
   }

   //we should have this db name in the tx map
   auto dbIter = dbMap_.find(txPtr->dbPtr_->getName());
   if (dbIter == dbMap_.end()) {
      throw WalletInterfaceException("missing db name in tx map");
   }
   auto& txStruct = dbIter->second;
   auto& txMap = txStruct->txMap_;

   //thread id has to be present too
   auto thrId = std::this_thread::get_id();
   auto iter = txMap.find(thrId);
   if (iter == txMap.end()) {
      throw WalletInterfaceException("missing thread id in tx map");
   }

   --txStruct->txCount_;
   if (iter->second->counter_ > 1) {
      //this is a nested tx, decrement and return false
      --iter->second->counter_;
      return nullptr;
   }

   //counter is 1, this is the parent tx, clean up the entry and return true
   auto lockPtr = std::move(iter->second->writeLock_);
   txMap.erase(iter);
   return lockPtr;
}

////////
void WalletIfaceTransaction::insert(const BinaryData& key, BinaryData& val)
{
   if (!insertLbd_) {
      throw WalletInterfaceException("insert lambda is not set");
   }
   BothBinaryDatas bbdVal(val);
   insertLbd_(key, bbdVal);
}

void WalletIfaceTransaction::insert(
   const BinaryData& key, const BinaryData& val)
{
   if (!insertLbd_) {
      throw WalletInterfaceException("insert lambda is not set");
   }
   BothBinaryDatas bbdVal(val);
   insertLbd_(key, bbdVal);
}

void WalletIfaceTransaction::insert(
   const BinaryData& key, SecureBinaryData& val)
{
   if (!insertLbd_) {
      throw WalletInterfaceException("insert lambda is not set");
   }
   BothBinaryDatas bbdVal(val);
   insertLbd_(key, bbdVal);
}

void WalletIfaceTransaction::erase(const BinaryData& key)
{
   if (!eraseLbd_) {
      throw WalletInterfaceException("erase lambda is not set");
   }
   eraseLbd_(key);
}

////////
std::shared_ptr<DBIfaceIterator> WalletIfaceTransaction::getIterator() const
{
   if (commit_) {
      throw WalletInterfaceException("cannot iterate over a write transaction");
   }
   return std::make_shared<WalletIfaceIterator>(this);
}

const BinaryDataRef WalletIfaceTransaction::getDataRef(
   const BinaryData& key) const
{
   if (commit_) {
      /*
      A write transaction may carry data that overwrites the db object data map.
      Check the modification map first.
      */

      try {
         const auto& dataPtr = getInsertDataForKey(key);
         if (!dataPtr->write_) {
            return {};
         }
         return dataPtr->value_.getRef();
      } catch (const NoDataInDB&) {
         /*
         Will throw if there's no data in the write tx.
         Look for it in the db instead.
         */
      }
   }

   auto iter = dataMapPtr_->dataMap_.find(key);
   if (iter == dataMapPtr_->dataMap_.end()) {
      return {};
   }
   return iter->second.getRef();
}

const std::shared_ptr<InsertData>& WalletIfaceTransaction::getInsertDataForKey(
   const BinaryData& key) const
{
   if (!getDataLbd_) {
      throw WalletInterfaceException("tx is missing get lbd");
   }
   return getDataLbd_(key);
}
