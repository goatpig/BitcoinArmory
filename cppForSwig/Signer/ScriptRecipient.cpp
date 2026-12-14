////////////////////////////////////////////////////////////////////////////////
//                                                                            //
//  Copyright (C) 2019-2025, goatpig                                          //
//  Distributed under the MIT license                                         //
//  See LICENSE-MIT or https://opensource.org/licenses/MIT                    //
//                                                                            //
////////////////////////////////////////////////////////////////////////////////

#include "ScriptRecipient.h"
#include <Utils/OpCodes.h>
#include <Utils/BtcUtils.h>
#include <TxClasses.h>

#include "PSBT.h"
#include "Signer.h"

using namespace Armory;
using namespace Armory::Signing;

////////////////////////////////////////////////////////////////////////////////
// exceptions
ScriptRecipientException::ScriptRecipientException(const std::string& err) :
   std::runtime_error(err)
{}

////////////////////////////////////////////////////////////////////////////////
// ScriptRecipient
ScriptRecipient::ScriptRecipient(SpendScriptType sst, uint64_t value) :
   type_(sst), value_(value)
{}

ScriptRecipient::~ScriptRecipient()
{}

////////
bool ScriptRecipient::isSame(const ScriptRecipient& rhs) const
{
   if (type_ != rhs.type_) {
      return false;
   }
   if (value_ != rhs.value_) {
      return false;
   }
   return getSerializedScript() == rhs.getSerializedScript();
}

const BinaryData& ScriptRecipient::getSerializedScript() const
{
   if (script_.empty()) {
      serialize();
   }
   return script_;
}

uint64_t ScriptRecipient::getValue() const
{
   if (value_ == 0) {
      throw ScriptRecipientException("invalid recipient value");
   }
   return value_;
}

const std::map<BinaryData, BIP32_AssetPath>&
ScriptRecipient::getBip32Paths() const
{
   return bip32Paths_;
}

////////
std::shared_ptr<ScriptRecipient>
ScriptRecipient::fromScript(BinaryDataRef dataRef)
{
   std::shared_ptr<ScriptRecipient> result_ptr;
   BinaryRefReader brr(dataRef);

   auto value = brr.get_uint64_t();
   auto script = brr.get_BinaryDataRef(brr.getSizeRemaining());

   BinaryRefReader brr_script(script);
   auto byte0 = brr_script.get_uint8_t();
   auto byte1 = brr_script.get_uint8_t();
   auto byte2 = brr_script.get_uint8_t();

   if (byte0 == 25 && byte1 == OP_DUP && byte2 == OP_HASH160) {
      auto byte3 = brr_script.get_uint8_t();
      if (byte3 == 20) {
         auto hash160 = brr_script.get_BinaryData(20);
         result_ptr = std::make_shared<Recipient_P2PKH>(hash160, value);
      }
   } else if (byte0 == 22 && byte1 == 0 && byte2 == 20) {
      auto hash160 = brr_script.get_BinaryData(20);
      result_ptr = std::make_shared<Recipient_P2WPKH>(hash160, value);
   } else if (byte0 == 23 && byte1 == OP_HASH160 && byte2 == 20) {
      auto hash160 = brr_script.get_BinaryData(20);
      result_ptr = std::make_shared<Recipient_P2SH>(hash160, value);
   } else if (byte0 == 34 && byte1 == 0 && byte2 == 32) {
      auto hash256 = brr_script.get_BinaryData(32);
      result_ptr = std::make_shared<Recipient_P2WSH>(hash256, value);
   } else {
      //is this an OP_RETURN?
      if (byte0 == script.getSize() - 1 && byte1 == OP_RETURN) {
         if (byte2 == OP_PUSHDATA1) {
            byte2 = brr_script.get_uint8_t();
         }
         auto opReturnMessage = brr_script.get_BinaryData(byte2);
         result_ptr = std::make_shared<Recipient_OPRETURN>(opReturnMessage);
      }
   }

   if (result_ptr == nullptr) {
      throw ScriptRecipientException("unexpected recipient script");
   }

   //the recipient is rebuilt from the type and payload read above, it
   //has to serialize back to the very same output, value included
   if (result_ptr->getSerializedScript() != dataRef) {
      throw ScriptRecipientException("recipient does not match its output");
   }
   return result_ptr;
}

std::shared_ptr<ScriptRecipient> ScriptRecipient::fromPSBT(
   BinaryRefReader& brr, const TxOut& txout)
{
   auto globalDataPairs = BtcUtils::getPSBTDataPairs(brr);
   std::map<BinaryData, BIP32_AssetPath> bip32Paths;
   std::map<BinaryData, BinaryData> prioprietaryPSBTData;
   std::map<BinaryData, BinaryData> scriptsPSBTData;

   for (const auto& dataPair : globalDataPairs) {
      const auto& key = dataPair.first;
      const auto& val = dataPair.second;

      //key type
      auto typePtr = key.getPtr();
      switch (*typePtr)
      {
         case PSBT::ENUM_OUTPUT::PSBT_OUT_BIP32_DERIVATION:
         {
            auto assetPath = BIP32_AssetPath::fromPSBT(key, val);
            auto insertIter = bip32Paths.emplace(
               assetPath.getPublicKey(), std::move(assetPath));

            if (!insertIter.second) {
               throw PSBT::DeserError("txout pubkey collision");
            }

            break;
         }

         case PSBT::ENUM_OUTPUT::PSBT_OUT_PROPRIETARY:
         {
            prioprietaryPSBTData.emplace(
               key.getSliceRef(1, key.getSize() - 1), val);
            break;
         }

         case PSBT::ENUM_OUTPUT::PSBT_OUT_REDEEM_SCRIPT:
         case PSBT::ENUM_OUTPUT::PSBT_OUT_WITNESS_SCRIPT:
         {
            if (key.getSize() != 1) {
               throw PSBT::DeserError("invalid txout script key len");
            }

            //not needed to sign, but needs carried over
            scriptsPSBTData.emplace(key, val);
            break;
         }

         default:
            throw PSBT::DeserError("unexpected txout key");
      }
   }

   auto scriptRecipient = ScriptRecipient::fromScript(txout.serializeRef());
   scriptRecipient->bip32Paths_ = std::move(bip32Paths);
   scriptRecipient->prioprietaryPSBTData_ = std::move(prioprietaryPSBTData);
   scriptRecipient->scriptsPSBTData_ = std::move(scriptsPSBTData);
   return scriptRecipient;
}

void ScriptRecipient::toPSBT(BinaryWriter& bw) const
{
   for (const auto& data : scriptsPSBTData_) {
      bw.put_var_int(data.first.getSize());
      bw.put_BinaryData(data.first);
      bw.put_var_int(data.second.getSize());
      bw.put_BinaryData(data.second);
   }

   for (const auto& bip32Path : bip32Paths_) {
      bw.put_var_int(bip32Path.first.getSize() + 1); //key length
      bw.put_uint8_t( //key type
         PSBT::ENUM_OUTPUT::PSBT_OUT_BIP32_DERIVATION);
      bw.put_BinaryData(bip32Path.first);

      //path
      bip32Path.second.toPSBT(bw);
   }

   for (auto& data : prioprietaryPSBTData_) {
      //key
      bw.put_var_int(data.first.getSize() + 1);
      bw.put_uint8_t(
         PSBT::ENUM_OUTPUT::PSBT_OUT_PROPRIETARY);
      bw.put_BinaryData(data.first);

      //val
      bw.put_var_int(data.second.getSize());
      bw.put_BinaryData(data.second);
   }

   //terminate
   bw.put_uint8_t(0);
}

////////
void ScriptRecipient::addBip32Path(const BIP32_AssetPath& bip32Path)
{
   auto insertIter = bip32Paths_.emplace(bip32Path.getPublicKey(), bip32Path);
   if (!insertIter.second) {
      if (insertIter.first->second != bip32Path) {
         throw ScriptRecipientException("bip32Path conflict");
      }
   }
}

void ScriptRecipient::merge(std::shared_ptr<ScriptRecipient> recipientPtr)
{
   if (type_ != recipientPtr->type_ ||
      value_ != recipientPtr->value_) {
      throw ScriptRecipientException("recipient mismatch");
   }

   serialize();
   recipientPtr->serialize();
   if (script_ != recipientPtr->script_) {
      throw ScriptRecipientException("recipient mismatch");
   }

   bip32Paths_.insert(
      recipientPtr->bip32Paths_.begin(),
      recipientPtr->bip32Paths_.end());

   prioprietaryPSBTData_.insert(
      recipientPtr->prioprietaryPSBTData_.begin(),
      recipientPtr->prioprietaryPSBTData_.end());

   scriptsPSBTData_.insert(
      recipientPtr->scriptsPSBTData_.begin(),
      recipientPtr->scriptsPSBTData_.end());
}

////////////////////////////////////////////////////////////////////////////////
// Recipient_P2PKH
Recipient_P2PKH::Recipient_P2PKH(const BinaryData& h160, uint64_t val) :
   ScriptRecipient(SpendScriptType::P2PKH, val), h160_(h160)
{
   if (h160_.getSize() != 20) {
      throw ScriptRecipientException("a160 is not 20 bytes long!");
   }
}

void Recipient_P2PKH::serialize() const
{
   BinaryWriter bw;
   bw.put_uint64_t(getValue());

   auto rawScript = BtcUtils::getP2PKHScript(h160_);
   bw.put_var_int(rawScript.getSize());
   bw.put_BinaryData(rawScript);
   script_ = std::move(bw.getData());
}

size_t Recipient_P2PKH::getSize() const
{ 
   return 34;
}

////////////////////////////////////////////////////////////////////////////////
// Recipient_P2PK
Recipient_P2PK::Recipient_P2PK(const BinaryData& pubkey, uint64_t val) :
   ScriptRecipient(SpendScriptType::P2PK, val), pubkey_(pubkey)
{
   if (pubkey.getSize() != 33 && pubkey.getSize() != 65) {
      throw ScriptRecipientException("invalid pubkey size in p2pk recipient");
   }
}

void Recipient_P2PK::serialize() const
{
   BinaryWriter bw;
   bw.put_uint64_t(getValue());

   auto rawScript = BtcUtils::getP2PKScript(pubkey_);
   bw.put_var_int(rawScript.getSize());
   bw.put_BinaryData(rawScript);
   script_ = std::move(bw.getData());
}

size_t Recipient_P2PK::getSize() const
{
   //8 for value, 1 for the script size, push byte + pubkey + OP_CHECKSIG
   return 11 + pubkey_.getSize();
}

////////////////////////////////////////////////////////////////////////////////
// Recipient_P2WPKH
Recipient_P2WPKH::Recipient_P2WPKH(const BinaryData& h160, uint64_t val) :
   ScriptRecipient(SpendScriptType::P2WPKH, val), h160_(h160)
{
   if (h160_.getSize() != 20) {
      throw ScriptRecipientException("a160 is not 20 bytes long!");
   }
}

void Recipient_P2WPKH::serialize() const
{
   BinaryWriter bw;
   bw.put_uint64_t(getValue());

   auto rawScript = BtcUtils::getP2WPKHOutputScript(h160_);
   bw.put_var_int(rawScript.getSize());
   bw.put_BinaryData(rawScript);
   script_ = std::move(bw.getData());
}

size_t Recipient_P2WPKH::getSize() const
{ 
   return 31;
}

////////////////////////////////////////////////////////////////////////////////
// Recipient_P2SH
Recipient_P2SH::Recipient_P2SH(const BinaryData& h160, uint64_t val) :
   ScriptRecipient(SpendScriptType::P2SH, val), h160_(h160)
{
   if (h160_.getSize() != 20) {
      throw ScriptRecipientException("a160 is not 20 bytes long!");
   }
}

void Recipient_P2SH::serialize() const
{
   BinaryWriter bw;
   bw.put_uint64_t(getValue());

   auto rawScript = BtcUtils::getP2SHScript(h160_);
   bw.put_var_int(rawScript.getSize());
   bw.put_BinaryData(rawScript);
   script_ = std::move(bw.getData());
}

size_t Recipient_P2SH::getSize() const
{
   return 32;
}

////////////////////////////////////////////////////////////////////////////////
// Recipient_P2WSH
Recipient_P2WSH::Recipient_P2WSH(const BinaryData& h256, uint64_t val) :
   ScriptRecipient(SpendScriptType::P2WSH, val), h256_(h256)
{
   if (h256_.getSize() != 32) {
      throw ScriptRecipientException("a256 is not 32 bytes long!");
   }
}

void Recipient_P2WSH::serialize() const
{
   BinaryWriter bw;
   bw.put_uint64_t(getValue());

   auto rawScript = BtcUtils::getP2WSHOutputScript(h256_);
   bw.put_var_int(rawScript.getSize());
   bw.put_BinaryData(rawScript);
   script_ = std::move(bw.getData());
}

size_t Recipient_P2WSH::getSize() const
{
   return 43;
}

////////////////////////////////////////////////////////////////////////////////
// Recipient_OPRETURN
Recipient_OPRETURN::Recipient_OPRETURN(const BinaryData& message) :
   ScriptRecipient(SpendScriptType::OPRETURN, 0), message_(message)
{
   if (message_.getSize() > 80) {
      throw ScriptRecipientException(
         "OP_RETURN message cannot exceed 80 bytes");
   }
}

void Recipient_OPRETURN::serialize() const
{
   BinaryWriter bw;
   bw.put_uint64_t(0);

   BinaryWriter bw_msg;
   auto size = message_.getSize();
   if (size > 75) {
      bw_msg.put_uint8_t(OP_PUSHDATA1);
      bw_msg.put_uint8_t(size);
   } else if (size > 0) {
      bw_msg.put_uint8_t(size);
   }

   if (size > 0) {
      bw_msg.put_BinaryData(message_);
   }
   bw.put_uint8_t(bw_msg.getSize() + 1);
   bw.put_uint8_t(OP_RETURN);
   bw.put_BinaryData(bw_msg.getData());
   script_ = bw.getData();
}

size_t Recipient_OPRETURN::getSize() const
{
   auto size = message_.getSize();
   if (size > 75)
      size += 2;
   else if (size > 0)
      size += 1;

   size += 10; //8 for value, one for the script size, one for op_return
   return size;
}

uint64_t Recipient_OPRETURN::getValue() const
{
   return 0;
}

////////////////////////////////////////////////////////////////////////////////
// Recipient_Universal
Recipient_Universal::Recipient_Universal(
   const BinaryData& script, uint64_t val) :
   ScriptRecipient(SpendScriptType::UNIVERSAL, val), binScript_(script)
{}

void Recipient_Universal::serialize() const
{
   if (!script_.empty()) {
      return;
   }

   BinaryWriter bw;
   bw.put_uint64_t(getValue());
   bw.put_var_int(binScript_.getSize());
   bw.put_BinaryData(binScript_);
   script_ = std::move(bw.getData());
}

size_t Recipient_Universal::getSize() const
{
   size_t varint_len = 1;
   if (binScript_.getSize() >= 0xfd) {
      varint_len = 3; //larger scripts would make the tx invalid
   }
   return 8 + binScript_.getSize() + varint_len;
}
