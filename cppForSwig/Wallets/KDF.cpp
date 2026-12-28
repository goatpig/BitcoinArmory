////////////////////////////////////////////////////////////////////////////////
//                                                                            //
//  Copyright (C) 2011-2015, Armory Technologies, Inc.                        //
//  Distributed under the GNU Affero General Public License (AGPL v3)         //
//  See LICENSE-ATI or http://www.gnu.org/licenses/agpl.html                  //
//                                                                            //
//  Copyright (C) 2016-2025, goatpig                                          //
//  Distributed under the MIT license                                         //
//  See LICENSE-MIT or https://opensource.org/licenses/MIT                    //
//                                                                            //
////////////////////////////////////////////////////////////////////////////////

#include "KDF.h"
#include "Utils/Cryptography.h"

#define KDF_ROMIX_VERSION  0x00000001
#define KDF_ROMIX_PREFIX   0xC100

using namespace Armory::Wallets;
using namespace Armory::Wallets::Encryption;
using namespace std::chrono_literals;
using namespace std::string_view_literals;

namespace {
   constexpr std::string_view HASH_FUNCTION_NAME = "sha512"sv;
   constexpr uint32_t HASH_OUTPUT_BYTES = 64;
   constexpr uint32_t KDF_OUTPUT_BYTES = 32;
}

////////////////////////////////////////////////////////////////////////////////
//// namespace KdfRomix
KdfRomix::Params KdfRomix::computeKdfParams(
   std::chrono::milliseconds targetCompute,
   uint32_t minMemReqtsB, bool verbose)
{
   // Create a random salt, even though this is probably unnecessary;
   // the variation in numIter and memReqts is probably effective enough
   SecureBinaryData salt = Cryptography::PRNG::generateRandomStrong(32);

   //12 bytes test key
   auto testKey = SecureBinaryData::fromString("- Test Key -");

   // Start the search for a memory value at 1kB or higher
   uint32_t memoryReqtBytes = std::max(minMemReqtsB, uint32_t(DEFAULT_KDF_START_MEMORY_B));
   memoryReqtBytes = std::min(memoryReqtBytes, uint32_t(KDF_MAX_MEMORY_B));

   std::chrono::milliseconds approx{0};
   while (true) {
      auto start = std::chrono::system_clock::now();
      auto sequenceCount = getSequenceCount(memoryReqtBytes);
      SecureBinaryData lookupTable;
      lookupTable.resize((size_t)sequenceCount * HASH_OUTPUT_BYTES);
      testKey = oneIter(testKey, sequenceCount, salt, lookupTable);
      auto end = std::chrono::system_clock::now();

      if ((end-start) >= targetCompute / 4 || memoryReqtBytes >= KDF_MAX_MEMORY_B) {
         break;
      }
      memoryReqtBytes *= 2;
   }

   // Depending on the search above (or if a low max memory was chosen,
   // we may need to do multiple iterations to achieve the desired compute
   // time on this system.
   std::chrono::milliseconds allIters{0};
   uint32_t numTest = 1;
   auto sequenceCount = getSequenceCount(memoryReqtBytes);
   SecureBinaryData lookupTable;
   lookupTable.resize((size_t)sequenceCount * HASH_OUTPUT_BYTES);
   while (true) {
      auto _testKey = testKey;
      auto start = std::chrono::system_clock::now();
      for (uint32_t i = 0; i < numTest; i++) {
         _testKey = oneIter(_testKey, sequenceCount, salt, lookupTable);
      }
      auto end = std::chrono::system_clock::now();
      allIters = std::chrono::duration_cast<std::chrono::milliseconds>(end-start);

      if (allIters >= 100ms) {
         break;
      }
      numTest *= 2;
   }

   uint64_t perIterMSec = allIters.count() / numTest;
   uint32_t numIterations = (uint32_t)(targetCompute.count() / (perIterMSec + 1));
   numIterations = (numIterations < 1 ? 1 : numIterations + 1);
   if (verbose) {
      std::cout << "System speed test results    : " << std::endl;
      std::cout << "   Total test of the KDF took: " << allIters.count() << " ms" << std::endl;
      std::cout << "                   to execute: " << numTest << " iterations" << std::endl;
      std::cout << "   Target computation time is: " << targetCompute.count() << " ms" << std::endl;
      std::cout << "    Lookup tabke mem usage is: " << memoryReqtBytes << " bytes" << std::endl;
      std::cout << "   Setting numIterations to  : " << numIterations << std::endl << std::endl;
   }
   return Params{memoryReqtBytes, numIterations, std::move(salt)};
}

////////
uint32_t KdfRomix::getSequenceCount(uint32_t memReqtBytes)
{
   //the lookup table is made of 64-byte slots, from 1 kB up to
   //KDF_MAX_DERIVE_MEMORY_B
   auto sequenceCount = memReqtBytes / HASH_OUTPUT_BYTES;
   if (sequenceCount < DEFAULT_KDF_START_MEMORY_B / HASH_OUTPUT_BYTES ||
      sequenceCount > KDF_MAX_DERIVE_MEMORY_B / HASH_OUTPUT_BYTES) {
      throw std::runtime_error("invalid KDF memory size");
   }
   return sequenceCount;
}

////////
SecureBinaryData KdfRomix::oneIter(const SecureBinaryData& password,
   uint32_t sequenceCount, const SecureBinaryData& salt,
   SecureBinaryData& lookupTable)
{
   //the table holds sequenceCount 64-byte slots, everything below runs
   //on sequenceCount
   if (sequenceCount < DEFAULT_KDF_START_MEMORY_B / HASH_OUTPUT_BYTES ||
      sequenceCount > KDF_MAX_DERIVE_MEMORY_B / HASH_OUTPUT_BYTES ||
      lookupTable.getSize() < (size_t)sequenceCount * HASH_OUTPUT_BYTES) {
      throw std::runtime_error("invalid KDF lookup table");
   }

   // Concatenate the salt/IV to the password
   SecureBinaryData saltedPassword = password + salt;

   // Prepare the lookup table
   lookupTable.fill(0);
   uint8_t* frontOfLUT = lookupTable.getPtr();

   // First hash to seed the lookup table, input is variable length anyway
   Cryptography::Hash::getSha512(saltedPassword.getRef(), frontOfLUT);

   // Compute sequenceCount consecutive hashes of the passphrase
   // Every iteration is stored in the next 64-bytes in the Lookup table
   for (uint32_t i = 1; i < sequenceCount; i++) {
      // Compute hash of slot i-1, put result in slot i
      BinaryDataRef prevRef(
         frontOfLUT + (size_t)(i - 1) * HASH_OUTPUT_BYTES, HASH_OUTPUT_BYTES);
      Cryptography::Hash::getSha512(prevRef,
         frontOfLUT + (size_t)i * HASH_OUTPUT_BYTES);
   }

   // LookupTable should be complete, now start lookup sequence.
   // Start with the last hash from the previous step
   SecureBinaryData X(
      frontOfLUT + (size_t)(sequenceCount - 1) * HASH_OUTPUT_BYTES,
      HASH_OUTPUT_BYTES);
   SecureBinaryData Y(HASH_OUTPUT_BYTES);

   // We "integerize" a hash value by taking the last 4 bytes of
   // as a uint32_t, and take modulo sequenceCount
   uint64_t* X64ptr = (uint64_t*)(X.getPtr());
   uint64_t* Y64ptr = (uint64_t*)(Y.getPtr());
   uint64_t* V64ptr = NULL;
   uint32_t newIndex;
   uint32_t const nXorOps = HASH_OUTPUT_BYTES / sizeof(uint64_t);

   // Pure ROMix would use sequenceCount_ for the number of lookups.
   // We divide by 2 to reduce computation time RELATIVE to the memory usage
   // This still provides sufficient LUT operations, but allows us to use more
   // memory in the same amount of time (and this is the justification for
   // the scrypt algorithm -- it is basically ROMix, modified for more
   // flexibility in controlling compute-time vs memory-usage).
   uint32_t const nLookups = sequenceCount / 2;
   for (uint32_t nSeq = 0; nSeq < nLookups; nSeq++) {
      // Interpret last 4 bytes of last result (mod seqCt) as next LUT index
      newIndex = *(uint32_t*)(X.getPtr() + HASH_OUTPUT_BYTES - 4) % sequenceCount;

      // V represents the hash result at <newIndex>
      V64ptr = (uint64_t*)(frontOfLUT + HASH_OUTPUT_BYTES * newIndex);

      // xor X with V, and store the result in X
      for (uint32_t i = 0; i < nXorOps; i++) {
         *(Y64ptr + i) = *(X64ptr + i) ^ *(V64ptr + i);
      }

      // Hash the xor'd data to get the next index for lookup
      BinaryDataRef bdrY(Y.getPtr(), HASH_OUTPUT_BYTES);
      Cryptography::Hash::getSha512(bdrY, X.getPtr());
   }

   // Truncate the final result to get the final key
   return X.getSliceCopy(0, KDF_OUTPUT_BYTES);
}

////////////////////////////////////////////////////////////////////////////////
SecureBinaryData KdfRomix::deriveKey(const Params& params,
   const SecureBinaryData& password)
{
   //sanity checks, before anything is allocated
   if (params.numIterations == 0) {
      throw std::runtime_error("invalid KDF params");
   }
   auto sequenceCount = getSequenceCount(params.memoryReqtBytes);

   SecureBinaryData masterKey = password;
   SecureBinaryData lookupTable;
   lookupTable.resize((size_t)sequenceCount * HASH_OUTPUT_BYTES);
   for (uint32_t i = 0; i < params.numIterations; i++) {
      masterKey = oneIter(masterKey,
         sequenceCount, params.salt, lookupTable);
   }
   return masterKey;
}

////////////////////////////////////////////////////////////////////////////////
bool KdfRomix::Params::operator==(const Params& rhs) const
{
   return memoryReqtBytes == rhs.memoryReqtBytes &&
      numIterations == rhs.numIterations &&
      salt == rhs.salt;
}

void KdfRomix::printParams(const Params& params)
{
   // SHA512 computes 64-byte outputs
   std::cout << "KDF Parameters:" << std::endl;
   std::cout << "   HashFunction : " << HASH_FUNCTION_NAME << std::endl;
   std::cout << "   Memory/thread: " << params.memoryReqtBytes << " bytes" << std::endl;
   std::cout << "   NumIterations: " << params.numIterations << std::endl;
   std::cout << "   Salt         : " << params.salt.toHexStr() << std::endl;
}

////////////////////////////////////////////////////////////////////////////////
//// KeyDerivationFunction
KeyDerivationFunction::KeyDerivationFunction()
{}

KeyDerivationFunction::~KeyDerivationFunction()
{}

bool KeyDerivationFunction::operator<(const KeyDerivationFunction& rhs)
{
   return getId() < rhs.getId();
}

std::shared_ptr<KeyDerivationFunction> KeyDerivationFunction::deserialize(
   const BinaryDataRef& data)
{
   BinaryRefReader brr(data);

   //check size
   auto totalLen = brr.get_var_int();
   if (totalLen != brr.getSizeRemaining()) {
      throw std::runtime_error("invalid serialized kdf size");
   }
   std::shared_ptr<KeyDerivationFunction> kdfPtr = nullptr;

   auto version = brr.get_uint32_t();
   auto prefix = brr.get_uint16_t();
   switch (prefix)
   {
      case KDF_ROMIX_PREFIX:
      {
         switch (version)
         {
            case 0x00000001:
            {
               //iterations
               auto iterations = brr.get_uint32_t();

               //memTarget
               auto memTarget = brr.get_uint32_t();
               if (memTarget % HASH_OUTPUT_BYTES != 0 ||
                  memTarget < DEFAULT_KDF_START_MEMORY_B ||
                  memTarget > KDF_MAX_DERIVE_MEMORY_B) {
                  //Armory doesn't create such sizes: this entry may be
                  //damaged. It still loads, keys it protects may not unlock
                  LOGWARN << "unexpected KDF memory size " << memTarget <<
                     ", this KDF entry may be damaged";
               }

               //salt
               auto len = brr.get_var_int();
               SecureBinaryData salt{std::move(brr.get_BinaryData(len))};

               kdfPtr = std::make_shared<KeyDerivationFunction_Romix>(
                  iterations, memTarget, std::move(salt));
               break;
            }

            default:
               throw std::runtime_error("unsupported kdf version");
         }

         break;
      }

      default:
         throw std::runtime_error("unexpected kdf prefix");
   }

   return kdfPtr;
}

////////////////////////////////////////////////////////////////////////////////
// KeyDerivationFunction_Romix
KeyDerivationFunction_Romix::KeyDerivationFunction_Romix(
   const std::chrono::milliseconds& unlockTime, uint32_t memTargetMB) :
   KeyDerivationFunction(),
   params_{KdfRomix::computeKdfParams(unlockTime, memTargetMB * 1024 * 1024)}
{}

////
KeyDerivationFunction_Romix::KeyDerivationFunction_Romix(
   unsigned iterations, unsigned memTargetBytes, SecureBinaryData salt) :
   KeyDerivationFunction(), params_{memTargetBytes, iterations, std::move(salt)}
{}

////
KeyDerivationFunction_Romix::~KeyDerivationFunction_Romix()
{}

////////////////////////////////////////////////////////////////////////////////
KdfId KeyDerivationFunction_Romix::computeID() const
{
   BinaryWriter bw;
   bw.put_BinaryDataRef(params_.salt.getRef());
   bw.put_uint32_t(params_.numIterations);
   bw.put_uint32_t(params_.memoryReqtBytes);

   BinaryData bd;
   bd.resize(32);
   Cryptography::Hash::getHash256(bw.getData(), bd.getPtr());
   return KdfId::fromBinaryData(bd);
}

const KdfId& KeyDerivationFunction_Romix::getId() const
{
   if (!id_.isValid()) {
      id_ = std::move(computeID());
   }
   return id_;
}

std::string KeyDerivationFunction_Romix::getDisplayName() const
{
   return "ROMIX";
}

////////////////////////////////////////////////////////////////////////////////
SecureBinaryData KeyDerivationFunction_Romix::deriveKey(
   const SecureBinaryData& rawKey) const
{
   return KdfRomix::deriveKey(params_, rawKey);
}

////////////////////////////////////////////////////////////////////////////////
BinaryData KeyDerivationFunction_Romix::serialize() const
{
   BinaryWriter bw;
   bw.put_uint32_t(KDF_ROMIX_VERSION);
   bw.put_uint16_t(KDF_ROMIX_PREFIX);
   bw.put_uint32_t(params_.numIterations);
   bw.put_uint32_t(params_.memoryReqtBytes);
   bw.put_var_int(params_.salt.getSize());
   bw.put_BinaryDataRef(params_.salt.getRef());

   BinaryWriter finalBw;
   finalBw.put_var_int(bw.getSize());
   finalBw.put_BinaryDataRef(bw.getDataRef());

   return finalBw.getData();
}

////////////////////////////////////////////////////////////////////////////////
bool KeyDerivationFunction_Romix::isSame(
   const KeyDerivationFunction* kdf) const
{
   auto kdfromix = dynamic_cast<const KeyDerivationFunction_Romix*>(kdf);
   if (kdfromix == nullptr) {
      return false;
   }
   return params_ == kdfromix->params_;
}

bool KeyDerivationFunction_Romix::isSimilar(
   const KeyDerivationFunction* kdf) const
{
   auto kdfromix = dynamic_cast<const KeyDerivationFunction_Romix*>(kdf);
   if (kdfromix == nullptr) {
      return false;
   }

   return params_.numIterations == kdfromix->params_.numIterations &&
      params_.memoryReqtBytes == kdfromix->params_.memoryReqtBytes;
}

////////////////////////////////////////////////////////////////////////////////
unsigned KeyDerivationFunction_Romix::memTarget() const
{
   return params_.memoryReqtBytes;
}

////////
unsigned KeyDerivationFunction_Romix::iterations() const
{
   return params_.numIterations;
}

////////
void KeyDerivationFunction_Romix::prettyPrint() const
{
   KdfRomix::printParams(params_);
}

////////////////////////////////////////////////////////////////////////////////
// KeyDerivationFunction_Passthrough
KeyDerivationFunction_Passthrough::KeyDerivationFunction_Passthrough() :
   KeyDerivationFunction(), id_{PASSTHROUGH_KDF_ID}
{}

KeyDerivationFunction_Passthrough::~KeyDerivationFunction_Passthrough()
{}

const KdfId& KeyDerivationFunction_Passthrough::getId() const
{
   return id_;
}

std::string KeyDerivationFunction_Passthrough::getDisplayName() const
{
   return "Passthrough";
}

SecureBinaryData KeyDerivationFunction_Passthrough::deriveKey(
   const SecureBinaryData& key) const
{
   return key;
}

bool KeyDerivationFunction_Passthrough::isSame(
   const KeyDerivationFunction* rhs) const
{
   return rhs->getId() == getId();
}

bool KeyDerivationFunction_Passthrough::isSimilar(
   const KeyDerivationFunction* rhs) const
{
   return rhs->getId() == getId();
}

BinaryData KeyDerivationFunction_Passthrough::serialize() const
{
   throw std::runtime_error("passthrough kdf cannot be serialized");
}
