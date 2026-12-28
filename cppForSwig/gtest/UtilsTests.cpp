////////////////////////////////////////////////////////////////////////////////
//                                                                            //
//  Copyright (C) 2011-2016, Armory Technologies, Inc.                        //
//  Distributed under the GNU Affero General Public License (AGPL v3)         //
//  See LICENSE-ATI or http://www.gnu.org/licenses/agpl.html                  //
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

#include <chrono>
#include <filesystem>
#include <fstream>
#include <cstring>

#ifndef _WIN32
#include <pwd.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <poll.h>
#endif
#include "TestUtils.h"
#include <Utils/ArmoryConfig.h>
#include <Utils/varint.h>
#include <Utils/DBUtils.h>
#include <Utils/FileUtils.h>
#include <Utils/UniversalTimer.h>
#include <Utils/JSON_codec.cpp>
#include <Utils/BCTX.h>
#include <Utils/TxOutScrRef.h>
#include <Utils/BIP15x_Handshake.h>

#include <Wallets/KDF.h>
#include <Wallets/AuthorizedPeers.h>
#include <hkdf.h>
#include "Server.h"
#include <Node/RPC.h>

#include <capnp/message.h>
#include <capnp/serialize.h>
#include "capnp/BDV.capnp.h"

using namespace std;
using namespace Armory;

////////////////////////////////////////////////////////////////////////////////
TEST(SettingsUtilsTest, GetKeyValsFromLines_SkipsEmptyLines)
{
   vector<string> lines{
      "",
      "key1=val1",
      "",
      "key2=val2",
      ""
   };

   auto keyVals = Config::SettingsUtils::getKeyValsFromLines(lines, '=');

   EXPECT_EQ(keyVals.size(), 2ULL);
   EXPECT_EQ(keyVals.at("key1"), "val1");
   EXPECT_EQ(keyVals.at("key2"), "val2");
   EXPECT_EQ(keyVals.find(""), keyVals.end());
}

////////////////////////////////////////////////////////////////////////////////
TEST(SettingsUtilsTest, StripQuotes)
{
   namespace SettingsUtils = Config::SettingsUtils;
   EXPECT_EQ(SettingsUtils::stripQuotes("abc"), "abc");
   EXPECT_EQ(SettingsUtils::stripQuotes("\"abc\""), "abc");
   EXPECT_EQ(SettingsUtils::stripQuotes("'abc'"), "abc");
   EXPECT_EQ(SettingsUtils::stripQuotes("\"abc"), "abc");
   EXPECT_EQ(SettingsUtils::stripQuotes("abc\""), "abc");
   EXPECT_EQ(SettingsUtils::stripQuotes("\"\""), "");
   EXPECT_EQ(SettingsUtils::stripQuotes(""), "");

   //a lone quote is both the first and the last character
   EXPECT_EQ(SettingsUtils::stripQuotes("\"").size(), 0ULL);
   EXPECT_EQ(SettingsUtils::stripQuotes("'").size(), 0ULL);
}

////////////////////////////////////////////////////////////////////////////////
// RFC 5869 (HKDF) unit tests for SHA-256.
class HKDF256Test : public ::testing::Test
{
protected:
   void SetUp() override
   {
      // Official SHA-256 test vector data from RFC 5869.
      string ikm1_hexstr = "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b";
      string salt1_hexstr = "000102030405060708090a0b0c";
      string info1_hexstr = "f0f1f2f3f4f5f6f7f8f9";
      string okm1_hexstr = "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865";
      string ikm2_hexstr = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f";
      string salt2_hexstr = "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeaf";
      string info2_hexstr = "b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff";
      string okm2_hexstr = "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87";
      string ikm3_hexstr = "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b";
      string okm3_hexstr = "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8";

      ikm1 = READHEX(ikm1_hexstr);
      salt1 = READHEX(salt1_hexstr);
      info1 = READHEX(info1_hexstr);
      okm1 = SecureBinaryData{READHEX(okm1_hexstr)};
      ikm2 = READHEX(ikm2_hexstr);
      salt2 = READHEX(salt2_hexstr);
      info2 = READHEX(info2_hexstr);
      okm2 = SecureBinaryData{READHEX(okm2_hexstr)};
      ikm3 = READHEX(ikm3_hexstr);
      okm3 = SecureBinaryData{READHEX(okm3_hexstr)};
   }

   BinaryData ikm1;
   BinaryData salt1;
   BinaryData info1;
   SecureBinaryData okm1;
   BinaryData ikm2;
   BinaryData salt2;
   BinaryData info2;
   SecureBinaryData okm2;
   BinaryData ikm3;
   SecureBinaryData okm3;
};

////////////////////////////////////////////////////////////////////////////////
// Check the official RFC 5869 test vectors.
TEST_F(HKDF256Test, RFC5869Vectors)
{
   BinaryData results1; results1.resize(42);
   BinaryData results2; results2.resize(82);
   BinaryData results3; results3.resize(42);
   hkdf_sha256(results1.getPtr(), results1.getSize(), salt1.getPtr(),
               salt1.getSize(), ikm1.getPtr(), ikm1.getSize(), info1.getPtr(),
               info1.getSize());
   hkdf_sha256(results2.getPtr(), results2.getSize(), salt2.getPtr(),
               salt2.getSize(), ikm2.getPtr(), ikm2.getSize(), info2.getPtr(),
               info2.getSize());
   hkdf_sha256(results3.getPtr(), results3.getSize(), nullptr, 0, ikm3.getPtr(),
               ikm3.getSize(), nullptr, 0);

   EXPECT_EQ(okm1, results1);
   EXPECT_EQ(okm2, results2);
   EXPECT_EQ(okm3, results3);
}

////////////////////////////////////////////////////////////////////////////////
class BinaryDataTest : public ::testing::Test
{
protected:
   void SetUp() override
   {
      str0_ = "";
      str4_ = "1234abcd";
      str5_ = "1234abcdef";

      bd0_ = READHEX(str0_);
      bd4_ = READHEX(str4_);
      bd5_ = READHEX(str5_);
   }

   string str0_;
   string str4_;
   string str5_;

   BinaryData bd0_;
   BinaryData bd4_;
   BinaryData bd5_;

};

////////////////////////////////////////////////////////////////////////////////
TEST_F(BinaryDataTest, Constructor)
{
   uint8_t* ptr = new uint8_t[4];
   ptr[0]='0'; // random junk
   ptr[1]='1';
   ptr[2]='2';
   ptr[3]='3';

   BinaryData a;
   BinaryData b; b.resize(4);
   BinaryData c(ptr, 2);
   BinaryData d(ptr, 4);
   BinaryData e(b);
   auto&& f = BinaryData::fromString("xyza"sv);

   EXPECT_EQ(a.getSize(), 0ULL);
   EXPECT_EQ(b.getSize(), 4ULL);
   EXPECT_EQ(c.getSize(), 2ULL);
   EXPECT_EQ(d.getSize(), 4ULL);
   EXPECT_EQ(e.getSize(), 4ULL);
   EXPECT_EQ(f.getSize(), 4ULL);

   EXPECT_TRUE( a.empty());
   EXPECT_FALSE(b.empty());
   EXPECT_FALSE(c.empty());
   EXPECT_FALSE(d.empty());
   EXPECT_FALSE(e.empty());

   BinaryDataRef g(f);
   BinaryDataRef h(d);
   BinaryData    i(g);

   EXPECT_EQ(   g.getSize(), 4ULL);
   EXPECT_EQ(   i.getSize(), 4ULL);
   EXPECT_TRUE( g==f);
   EXPECT_FALSE(g==h);
   EXPECT_TRUE( i==g);

   delete[] ptr;
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(BinaryDataTest, CopyFrom)
{
   BinaryData a,b,c,d,e,f;
   a.copyFrom((uint8_t*)bd0_.getPtr(), bd0_.getSize());
   b.copyFrom((uint8_t*)bd4_.getPtr(), (uint8_t*)bd4_.getPtr()+4);
   c.copyFrom((uint8_t*)bd4_.getPtr(), bd4_.getSize());
   d.copyFrom(str5_);
   e.copyFrom(a);

   BinaryDataRef i(b);
   f.copyFrom(i);

   EXPECT_EQ(a.getSize(), 0ULL);
   EXPECT_EQ(b.getSize(), 4ULL);
   EXPECT_EQ(c.getSize(), 4ULL);
   EXPECT_EQ(a,e);
   EXPECT_EQ(b,c);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(BinaryDataTest, CopyTo)
{
   BinaryData a,b,c,d,e,f,g,h;
   bd0_.copyTo(a);
   bd4_.copyTo(b);

   c.resize(bd5_.getSize());
   bd5_.copyTo(c.getPtr());

   size_t sz = 2;
   d.resize(sz);
   e.resize(sz);
   bd5_.copyTo(d.getPtr(), sz);
   bd5_.copyTo(e.getPtr(), bd5_.getSize()-sz, sz);

   f.copyFrom(bd5_.getPtr(), bd5_.getPtr()+sz);

   EXPECT_TRUE(a==bd0_);
   EXPECT_TRUE(b==bd4_);
   EXPECT_TRUE(c==bd5_);
   EXPECT_TRUE(bd5_.startsWith(d));
   EXPECT_TRUE(bd5_.endsWith(e));
   EXPECT_TRUE(d==f);

   EXPECT_EQ(a.getSize(), 0ULL);
   EXPECT_EQ(b.getSize(), 4ULL);
   EXPECT_EQ(c.getSize(), 5ULL);
   EXPECT_EQ(d.getSize(), 2ULL);
   EXPECT_NE(b,c);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(BinaryDataTest, Fill)
{
   BinaryData a, b, c;
   b.resize(1);
   c.resize(4);
   BinaryData aAns = READHEX("");
   BinaryData bAns = READHEX("aa");
   BinaryData cAns = READHEX("aaaaaaaa");

   a.fill(0xaa);
   b.fill(0xaa);
   c.fill(0xaa);

   EXPECT_EQ(a, aAns);
   EXPECT_EQ(b, bAns);
   EXPECT_EQ(c, cAns);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(BinaryDataTest, IndexOp)
{
   EXPECT_EQ(bd4_[0], 0x12);
   EXPECT_EQ(bd4_[1], 0x34);
   EXPECT_EQ(bd4_[2], 0xab);
   EXPECT_EQ(bd4_[3], 0xcd);

   EXPECT_EQ(bd4_[-4], 0x12);
   EXPECT_EQ(bd4_[-3], 0x34);
   EXPECT_EQ(bd4_[-2], 0xab);
   EXPECT_EQ(bd4_[-1], 0xcd);

   bd4_[1] = 0xff;
   EXPECT_EQ(bd4_[0], 0x12);
   EXPECT_EQ(bd4_[1], 0xff);
   EXPECT_EQ(bd4_[2], 0xab);
   EXPECT_EQ(bd4_[3], 0xcd);

   EXPECT_EQ(bd4_[-4], 0x12);
   EXPECT_EQ(bd4_[-3], 0xff);
   EXPECT_EQ(bd4_[-2], 0xab);
   EXPECT_EQ(bd4_[-1], 0xcd);

   EXPECT_EQ(bd4_.toHexStr(), string("12ffabcd"));
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(BinaryDataTest, SliceBounds)
{
   BinaryData bd = READHEX("00010203");
   BinaryDataRef bdr = bd.getRef();
   SecureBinaryData sbd(bd.getRef());

   //in range
   EXPECT_EQ(bd.getSliceRef(1, 3), READHEX("010203"));
   EXPECT_EQ(bd.getSliceCopy(-2, 2), READHEX("0203"));
   EXPECT_EQ(bdr.getSliceRef(-4, 4), bd);
   EXPECT_EQ(bdr.getSliceCopy(1, 2), READHEX("0102"));
   EXPECT_EQ(sbd.getSliceCopy(3, 1), READHEX("03"));
   EXPECT_EQ(bd.getSliceRef(4, 0).getSize(), 0U);

   //a length that wraps start + length around
   auto huge = SIZE_MAX;
   EXPECT_TRUE(bd.getSliceRef(1, huge).empty());
   EXPECT_TRUE(bd.getSliceCopy(1, huge).empty());
   EXPECT_TRUE(bdr.getSliceRef(1, huge).empty());
   EXPECT_TRUE(bdr.getSliceCopy(1, huge).empty());
   EXPECT_THROW(sbd.getSliceCopy(1, huge), std::runtime_error);

   //a negative start before the beginning
   EXPECT_TRUE(bd.getSliceRef(-5, 1).empty());
   EXPECT_TRUE(bd.getSliceCopy(-5, 1).empty());
   EXPECT_TRUE(bdr.getSliceRef(-5, 1).empty());
   EXPECT_TRUE(bdr.getSliceCopy(-5, 1).empty());

   //past the end
   EXPECT_TRUE(bd.getSliceRef(3, 2).empty());
   EXPECT_TRUE(bdr.getSliceCopy(5, 0).empty());
   EXPECT_THROW(sbd.getSliceCopy(5, 0), std::runtime_error);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(BinaryDataTest, StartsEndsWith)
{
   BinaryData a = READHEX("abcd");
   EXPECT_TRUE( bd0_.startsWith(bd0_));
   EXPECT_TRUE( bd4_.startsWith(bd0_));
   EXPECT_TRUE( bd5_.startsWith(bd4_));
   EXPECT_TRUE( bd5_.startsWith(bd5_));
   EXPECT_FALSE(bd4_.startsWith(bd5_));
   EXPECT_TRUE( bd0_.startsWith(bd0_));
   EXPECT_FALSE(bd0_.startsWith(bd4_));
   EXPECT_FALSE(bd5_.endsWith(a));
   EXPECT_TRUE( bd4_.endsWith(a));
   EXPECT_FALSE(bd0_.endsWith(a));
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(BinaryDataTest, Append)
{
   BinaryData a = READHEX("ef");

   BinaryData static4 = bd4_;

   BinaryData b = bd4_ + a;
   BinaryData c = bd4_.append(a);

   BinaryDataRef d(a);
   bd4_.copyFrom(static4);
   BinaryData e = bd4_.append(d);
   bd4_.copyFrom(static4);
   BinaryData f = bd4_.append(a.getPtr(), 1);
   bd4_.copyFrom(static4);
   BinaryData g = bd4_.append(0xef);

   BinaryData h = bd0_ + a;
   BinaryData i = bd0_.append(a);
   bd0_.resize(0);
   BinaryData j = bd0_.append(a.getPtr(), 1);
   bd0_.resize(0);
   BinaryData k = bd0_.append(0xef);
   
   EXPECT_EQ(bd5_, b);
   EXPECT_EQ(bd5_, c);
   EXPECT_EQ(bd5_, e);
   EXPECT_EQ(bd5_, f);
   EXPECT_EQ(bd5_, g);

   EXPECT_NE(bd5_, h);
   EXPECT_EQ(a, h);
   EXPECT_EQ(a, i);
   EXPECT_EQ(a, j);
   EXPECT_EQ(a, k);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(BinaryDataTest, Inequality)
{
   EXPECT_FALSE(bd0_ < bd0_);
   EXPECT_TRUE( bd0_ < bd4_);
   EXPECT_TRUE( bd0_ < bd5_);

   EXPECT_FALSE(bd4_ < bd0_);
   EXPECT_FALSE(bd4_ < bd4_);
   EXPECT_TRUE( bd4_ < bd5_);

   EXPECT_FALSE(bd5_ < bd0_);
   EXPECT_FALSE(bd5_ < bd4_);
   EXPECT_FALSE(bd5_ < bd5_);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(BinaryDataTest, Equality)
{
   EXPECT_TRUE( bd0_==bd0_);
   EXPECT_TRUE( bd4_==bd4_);
   EXPECT_FALSE(bd4_==bd5_);
   EXPECT_TRUE( bd0_!=bd4_);
   EXPECT_TRUE( bd0_!=bd5_);
   EXPECT_TRUE( bd4_!=bd5_);
   EXPECT_FALSE(bd4_!=bd4_);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(BinaryDataTest, ToString)
{
   EXPECT_EQ(bd0_.toHexStr(), str0_);
   EXPECT_EQ(bd4_.toHexStr(), str4_);
   EXPECT_EQ(bd4_.toHexStr(), str4_);

   string a,b;
   bd0_.copyTo(a);
   bd4_.copyTo(b);
   EXPECT_EQ(bd0_.toBinStr(), a);
   EXPECT_EQ(bd4_.toBinStr(), b);

   string stra("cdab3412");
   BinaryData bda = READHEX(stra);

   EXPECT_EQ(bd4_.toHexStr(true), stra);
   EXPECT_EQ(bd4_.toBinStr(true), bda.toBinStr());
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(BinaryDataTest, Endianness)
{
   BinaryData a = READHEX("cdab3412");
   BinaryData b = READHEX("1234cdab");

   BinaryData static4 = bd4_;

   EXPECT_EQ(   a.copySwapEndian(), bd4_);
   EXPECT_EQ(bd4_.copySwapEndian(),    a);
   EXPECT_EQ(bd0_.copySwapEndian(), bd0_);


   bd4_ = static4;
   bd4_.swapEndian();
   EXPECT_EQ(bd4_, a);

   bd4_ = static4;
   bd4_.swapEndian(2);
   EXPECT_EQ(bd4_, b);

   bd4_ = static4;
   bd4_.swapEndian(2,2);
   EXPECT_EQ(bd4_, b);

   bd4_ = static4;
   bd4_.swapEndian(2,4);
   EXPECT_EQ(bd4_, b);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(BinaryDataTest, IntToBinData)
{
   // 0x1234 in src code is always interpreted by the compiler as
   // big-endian, regardless of the underlying architecture.  So 
   // writing 0x1234 will be interpretted as an integer with value
   // 4660 on all architectures.  
   BinaryData a,b;

   a = BinaryData::IntToStrLE<uint8_t>(0xab);
   b = BinaryData::IntToStrBE<uint8_t>(0xab);
   EXPECT_EQ(a, READHEX("ab"));
   EXPECT_EQ(b, READHEX("ab"));

   a = BinaryData::IntToStrLE<uint16_t>(0xabcd);
   b = BinaryData::IntToStrBE<uint16_t>(0xabcd);
   EXPECT_EQ(a, READHEX("cdab"));
   EXPECT_EQ(b, READHEX("abcd"));

   a = BinaryData::IntToStrLE((uint16_t)0xabcd);
   b = BinaryData::IntToStrBE((uint16_t)0xabcd);
   EXPECT_EQ(a, READHEX("cdab"));
   EXPECT_EQ(b, READHEX("abcd"));

   // This fails b/c it auto "promotes" non-suffix literals to 4-byte ints
   a = BinaryData::IntToStrLE(0xabcd);
   b = BinaryData::IntToStrBE(0xabcd);
   EXPECT_NE(a, READHEX("cdab"));
   EXPECT_NE(b, READHEX("abcd"));

   a = BinaryData::IntToStrLE(0xfec38a11);
   b = BinaryData::IntToStrBE(0xfec38a11);
   EXPECT_EQ(a, READHEX("118ac3fe"));
   EXPECT_EQ(b, READHEX("fec38a11"));

   a = BinaryData::IntToStrLE(0x00000000fec38a11ULL);
   b = BinaryData::IntToStrBE(0x00000000fec38a11ULL);
   EXPECT_EQ(a, READHEX("118ac3fe00000000"));
   EXPECT_EQ(b, READHEX("00000000fec38a11"));

}

////////////////////////////////////////////////////////////////////////////////
TEST_F(BinaryDataTest, BinDataToInt)
{
   uint8_t   a8,  b8;
   uint16_t a16, b16;
   uint32_t a32, b32;
   uint64_t a64, b64;

   a8 = BinaryData::StrToIntBE<uint8_t>(READHEX("ab"));
   b8 = BinaryData::StrToIntLE<uint8_t>(READHEX("ab"));
   EXPECT_EQ(a8, 0xab);
   EXPECT_EQ(b8, 0xab);

   a16 = BinaryData::StrToIntBE<uint16_t>(READHEX("abcd"));
   b16 = BinaryData::StrToIntLE<uint16_t>(READHEX("abcd"));
   EXPECT_EQ(a16, 0xabcd);
   EXPECT_EQ(b16, 0xcdab);

   a32 = BinaryData::StrToIntBE<uint32_t>(READHEX("fec38a11"));
   b32 = BinaryData::StrToIntLE<uint32_t>(READHEX("fec38a11"));
   EXPECT_EQ(a32, 0xfec38a11ULL);
   EXPECT_EQ(b32, 0x118ac3feULL);

   a64 = BinaryData::StrToIntBE<uint64_t>(READHEX("00000000fec38a11"));
   b64 = BinaryData::StrToIntLE<uint64_t>(READHEX("00000000fec38a11"));
   EXPECT_EQ(a64, 0x00000000fec38a11ULL);
   EXPECT_EQ(b64, 0x118ac3fe00000000ULL);
    
   // These are really just identical tests, I have no idea whether it
   // was worth spending the time to write these, and even this comment
   // here explaining how it was probably a waste of time...
   a8 = READ_UINT8_BE(READHEX("ab"));
   b8 = READ_UINT8_LE(READHEX("ab"));
   EXPECT_EQ(a8, 0xab);
   EXPECT_EQ(b8, 0xab);

   a16 = READ_UINT16_BE(READHEX("abcd"));
   b16 = READ_UINT16_LE(READHEX("abcd"));
   EXPECT_EQ(a16, 0xabcd);
   EXPECT_EQ(b16, 0xcdab);

   a32 = READ_UINT32_BE(READHEX("fec38a11"));
   b32 = READ_UINT32_LE(READHEX("fec38a11"));
   EXPECT_EQ(a32, 0xfec38a11);
   EXPECT_EQ(b32, 0x118ac3feULL);

   a64 = READ_UINT64_BE(READHEX("00000000fec38a11"));
   b64 = READ_UINT64_LE(READHEX("00000000fec38a11"));
   EXPECT_EQ(a64, 0x00000000fec38a11);
   EXPECT_EQ(b64, 0x118ac3fe00000000ULL);

   // Test the all-on-one read-int macros
   a8 = READ_UINT8_HEX_BE("ab");
   b8 = READ_UINT8_HEX_LE("ab");
   EXPECT_EQ(a8, 0xab);
   EXPECT_EQ(b8, 0xab);

   a16 = READ_UINT16_HEX_BE("abcd");
   b16 = READ_UINT16_HEX_LE("abcd");
   EXPECT_EQ(a16, 0xabcd);
   EXPECT_EQ(b16, 0xcdab);

   a32 = READ_UINT32_HEX_BE("fec38a11");
   b32 = READ_UINT32_HEX_LE("fec38a11");
   EXPECT_EQ(a32, 0xfec38a11);
   EXPECT_EQ(b32, 0x118ac3feULL);

   a64 = READ_UINT64_HEX_BE("00000000fec38a11");
   b64 = READ_UINT64_HEX_LE("00000000fec38a11");
   EXPECT_EQ(a64, 0x00000000fec38a11);
   EXPECT_EQ(b64, 0x118ac3fe00000000ULL);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(BinaryDataTest, Find)
{
   BinaryData a = READHEX("12");
   BinaryData b = READHEX("34");
   BinaryData c = READHEX("abcd");
   BinaryData d = READHEX("ff");

   EXPECT_EQ(bd0_.find(bd0_),     0);
   EXPECT_EQ(bd0_.find(bd4_),    -1);
   EXPECT_EQ(bd0_.find(bd4_, 2), -1);
   EXPECT_EQ(bd4_.find(bd0_),     0);
   EXPECT_EQ(bd4_.find(bd0_, 2),  2);

   EXPECT_EQ(bd4_.find(a),  0);
   EXPECT_EQ(bd4_.find(b),  1);
   EXPECT_EQ(bd4_.find(c),  2);
   EXPECT_EQ(bd4_.find(d), -1);

   EXPECT_EQ(bd4_.find(a, 0),  0);
   EXPECT_EQ(bd4_.find(b, 0),  1);
   EXPECT_EQ(bd4_.find(c, 0),  2);
   EXPECT_EQ(bd4_.find(d, 0), -1);

   EXPECT_EQ(bd4_.find(a, 1), -1);
   EXPECT_EQ(bd4_.find(b, 1),  1);
   EXPECT_EQ(bd4_.find(c, 1),  2);
   EXPECT_EQ(bd4_.find(d, 1), -1);

   EXPECT_EQ(bd4_.find(a, 4), -1);
   EXPECT_EQ(bd4_.find(b, 4), -1);
   EXPECT_EQ(bd4_.find(c, 4), -1);
   EXPECT_EQ(bd4_.find(d, 4), -1);

   EXPECT_EQ(bd4_.find(a, 8), -1);
   EXPECT_EQ(bd4_.find(b, 8), -1);
   EXPECT_EQ(bd4_.find(c, 8), -1);
   EXPECT_EQ(bd4_.find(d, 8), -1);
}

TEST_F(BinaryDataTest, Contains)
{
   BinaryData a = READHEX("12");
   BinaryData b = READHEX("34");
   BinaryData c = READHEX("abcd");
   BinaryData d = READHEX("ff");

   EXPECT_TRUE( bd0_.contains(bd0_));
   EXPECT_FALSE(bd0_.contains(bd4_));
   EXPECT_FALSE(bd0_.contains(bd4_, 2));

   EXPECT_TRUE( bd4_.contains(a));
   EXPECT_TRUE( bd4_.contains(b));
   EXPECT_TRUE( bd4_.contains(c));
   EXPECT_FALSE(bd4_.contains(d));

   EXPECT_TRUE( bd4_.contains(a, 0));
   EXPECT_TRUE( bd4_.contains(b, 0));
   EXPECT_TRUE( bd4_.contains(c, 0));
   EXPECT_FALSE(bd4_.contains(d, 0));

   EXPECT_FALSE(bd4_.contains(a, 1));
   EXPECT_TRUE( bd4_.contains(b, 1));
   EXPECT_TRUE( bd4_.contains(c, 1));
   EXPECT_FALSE(bd4_.contains(d, 1));

   EXPECT_FALSE(bd4_.contains(a, 4));
   EXPECT_FALSE(bd4_.contains(b, 4));
   EXPECT_FALSE(bd4_.contains(c, 4));
   EXPECT_FALSE(bd4_.contains(d, 4));

   EXPECT_FALSE(bd4_.contains(a, 8));
   EXPECT_FALSE(bd4_.contains(b, 8));
   EXPECT_FALSE(bd4_.contains(c, 8));
   EXPECT_FALSE(bd4_.contains(d, 8));
}

TEST_F(BinaryDataTest, DISABLED_CompareBench)
{
   auto start = chrono::system_clock::now();

   unsigned setSize = 5000000;
   unsigned compareSize = 100000;

   //setup
   set<BinaryData> dataSet;
   unordered_set<BinaryData, BinaryData::Hasher, BinaryData::IsEqual> udSet;
   set<BinaryData> compareSet;
   for (unsigned i=0; i<setSize; i++) {
      auto hash = Cryptography::PRNG::fortuna.generateRandom(32);

      if ((hash.getPtr()[0] % 8) == 0 && compareSet.size() < compareSize) {
         compareSet.emplace(hash);
      }
      udSet.emplace(hash);
      dataSet.emplace(move(hash));
   }

   for (unsigned i=0; i<compareSize; i++) {
      compareSet.emplace(Cryptography::PRNG::fortuna.generateRandom(32));
   }

   ASSERT_EQ(dataSet.size(), setSize);
   ASSERT_EQ(compareSet.size(), compareSize*2);

   auto stop = chrono::system_clock::now();
   auto duration = chrono::duration_cast<chrono::milliseconds>(stop - start);
   std::cout << "setup in " << duration.count() << " ms" << std::endl;

   //set
   start = chrono::system_clock::now();
   unsigned hits = 0;
   for (const auto& hash : compareSet) {
      auto iter = dataSet.find(hash);
      if (iter != dataSet.end()) {
         hits++;
      }
   }

   EXPECT_EQ(hits, compareSize);
   stop = chrono::system_clock::now();
   duration = chrono::duration_cast<chrono::milliseconds>(stop - start);
   std::cout << "compared set in " << duration.count() << " ms" << std::endl;

   //unordered set
   start = chrono::system_clock::now();
   hits = 0;
   for (const auto& hash : compareSet) {
      auto iter = udSet.find(hash);
      if (iter != udSet.end())
         hits++;
   }

   EXPECT_EQ(hits, compareSize);
   stop = chrono::system_clock::now();
   duration = chrono::duration_cast<chrono::milliseconds>(stop - start);
   std::cout << "compared unordered set in " << duration.count() << " ms" << std::endl;
}

////////////////////////////////////////////////////////////////////////////////
class BinaryDataRefTest : public ::testing::Test
{
protected:
   void SetUp() override
   {
      str0_ = "";
      str4_ = "1234abcd";
      str5_ = "1234abcdef";

      bd0_ = READHEX(str0_);
      bd4_ = READHEX(str4_);
      bd5_ = READHEX(str5_);

      bdr__ = BinaryDataRef();
      bdr0_ = BinaryDataRef(bd0_);
      bdr4_ = BinaryDataRef(bd4_);
      bdr5_ = BinaryDataRef(bd5_);
   }

   string str0_;
   string str4_;
   string str5_;

   BinaryData bd0_;
   BinaryData bd4_;
   BinaryData bd5_;

   BinaryDataRef bdr__;
   BinaryDataRef bdr0_;
   BinaryDataRef bdr4_;
   BinaryDataRef bdr5_;
};

////////////////////////////////////////////////////////////////////////////////
TEST_F(BinaryDataRefTest, Constructor)
{
   BinaryDataRef a;
   BinaryDataRef b((uint8_t*)bd0_.getPtr(), bd0_.getSize());
   BinaryDataRef c((uint8_t*)bd0_.getPtr(), (uint8_t*)bd0_.getPtr());
   BinaryDataRef d((uint8_t*)bd4_.getPtr(), bd4_.getSize());
   BinaryDataRef e((uint8_t*)bd4_.getPtr(), (uint8_t*)bd4_.getPtr()+4);
   BinaryDataRef f(bd0_);
   BinaryDataRef g(bd4_);
   auto&& h = BinaryData::fromString(str0_);
   auto&& i = BinaryData::fromString(str4_);

   EXPECT_TRUE(a.getPtr()==NULL);
   EXPECT_EQ(a.getSize(), 0ULL);

   EXPECT_TRUE(b.getPtr()==NULL);
   EXPECT_EQ(b.getSize(), 0ULL);

   EXPECT_TRUE(c.getPtr()==NULL);
   EXPECT_EQ(c.getSize(), 0ULL);

   EXPECT_FALSE(d.getPtr()==NULL);
   EXPECT_EQ(d.getSize(), 4ULL);

   EXPECT_FALSE(e.getPtr()==NULL);
   EXPECT_EQ(e.getSize(), 4ULL);

   EXPECT_TRUE(f.getPtr()==NULL);
   EXPECT_EQ(f.getSize(), 0ULL);

   EXPECT_FALSE(g.getPtr()==NULL);
   EXPECT_EQ(g.getSize(), 4ULL);

   EXPECT_TRUE(h.getPtr()==NULL);
   EXPECT_EQ(h.getSize(), 0ULL);

   EXPECT_FALSE(i.getPtr()==NULL);
   EXPECT_EQ(i.getSize(), 8ULL);

   EXPECT_TRUE( a.empty());
   EXPECT_TRUE( b.empty());
   EXPECT_TRUE( c.empty());
   EXPECT_FALSE(d.empty());
   EXPECT_FALSE(e.empty());
   EXPECT_TRUE( f.empty());
   EXPECT_FALSE(g.empty());
   EXPECT_TRUE( h.empty());
   EXPECT_FALSE(i.empty());
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(BinaryDataRefTest, PostConstruct)
{
   BinaryDataRef a,b,c,d,e,f,g,h,i;

   b.setRef((uint8_t*)bd0_.getPtr(), bd0_.getSize());
   c.setRef((uint8_t*)bd0_.getPtr(), (uint8_t*)bd0_.getPtr());
   d.setRef((uint8_t*)bd4_.getPtr(), bd4_.getSize());
   e.setRef((uint8_t*)bd4_.getPtr(), (uint8_t*)bd4_.getPtr()+4);
   f.setRef(bd0_);
   g.setRef(bd4_);
   h.setRef(str0_);
   i.setRef(str4_);

   EXPECT_TRUE(a.getPtr()==NULL);
   EXPECT_EQ(a.getSize(), 0ULL);

   EXPECT_TRUE(b.getPtr()==NULL);
   EXPECT_EQ(b.getSize(), 0ULL);

   EXPECT_TRUE(c.getPtr()==NULL);
   EXPECT_EQ(c.getSize(), 0ULL);

   EXPECT_FALSE(d.getPtr()==NULL);
   EXPECT_EQ(d.getSize(), 4ULL);

   EXPECT_FALSE(e.getPtr()==NULL);
   EXPECT_EQ(e.getSize(), 4ULL);

   EXPECT_TRUE(f.getPtr()==NULL);
   EXPECT_EQ(f.getSize(), 0ULL);

   EXPECT_FALSE(g.getPtr()==NULL);
   EXPECT_EQ(g.getSize(), 4ULL);

   EXPECT_FALSE(h.getPtr()==NULL);
   EXPECT_EQ(h.getSize(), 0ULL);

   EXPECT_FALSE(i.getPtr()==NULL);
   EXPECT_EQ(i.getSize(), 8ULL);

   EXPECT_TRUE( a.empty());
   EXPECT_TRUE( b.empty());
   EXPECT_TRUE( c.empty());
   EXPECT_FALSE(d.empty());
   EXPECT_FALSE(e.empty());
   EXPECT_TRUE( f.empty());
   EXPECT_FALSE(g.empty());
   EXPECT_TRUE(h.empty());
   EXPECT_FALSE(i.empty());
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(BinaryDataRefTest, CopyTo)
{
   BinaryData a,b,c,d,e,f,g,h;
   bdr0_.copyTo(a);
   bdr4_.copyTo(b);

   c.resize(bdr5_.getSize());
   bdr5_.copyTo(c.getPtr());

   size_t sz = 2;
   d.resize(sz);
   e.resize(sz);
   bdr5_.copyTo(d.getPtr(), sz);
   bdr5_.copyTo(e.getPtr(), bdr5_.getSize()-sz, sz);

   f.copyFrom(bdr5_.getPtr(), bdr5_.getPtr()+sz);

   EXPECT_TRUE(a==bdr0_);
   EXPECT_TRUE(b==bdr4_);
   EXPECT_TRUE(c==bdr5_);
   EXPECT_TRUE(bdr5_.startsWith(d));
   EXPECT_TRUE(bdr5_.endsWith(e));
   EXPECT_TRUE(d==f);

   EXPECT_EQ(a.getSize(), 0ULL);
   EXPECT_EQ(b.getSize(), 4ULL);
   EXPECT_EQ(c.getSize(), 5ULL);
   EXPECT_EQ(d.getSize(), 2ULL);
   EXPECT_NE(b,c);

   g = bdr0_.copy();
   h = bdr4_.copy();

   EXPECT_EQ(g, bdr0_);
   EXPECT_EQ(h, bdr4_);
   EXPECT_EQ(g, bdr0_.copy());
   EXPECT_EQ(h, bdr4_.copy());

   EXPECT_EQ(bdr0_, g);
   EXPECT_EQ(bdr4_, h);
   EXPECT_EQ(bdr0_.copy(), g);
   EXPECT_EQ(bdr4_.copy(), h);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(BinaryDataRefTest, ToString)
{
   EXPECT_EQ(bdr0_.toHexStr(), str0_);
   EXPECT_EQ(bdr4_.toHexStr(), str4_);
   EXPECT_EQ(bdr4_.toHexStr(), str4_);

   string a,b;
   bdr0_.copyTo(a);
   bdr4_.copyTo(b);
   EXPECT_EQ(bd0_.toBinStr(), a);
   EXPECT_EQ(bd4_.toBinStr(), b);

   string stra("cdab3412");
   BinaryData bda = READHEX(stra);

   EXPECT_EQ(bdr4_.toHexStr(true), stra);
   EXPECT_EQ(bdr4_.toBinStr(true), bda.toBinStr());

}

////////////////////////////////////////////////////////////////////////////////
TEST_F(BinaryDataRefTest, Find)
{
   BinaryData a = READHEX("12");
   BinaryData b = READHEX("34");
   BinaryData c = READHEX("abcd");
   BinaryData d = READHEX("ff");

   EXPECT_EQ(bdr0_.find(bdr0_),     0);
   EXPECT_EQ(bdr0_.find(bdr4_),    -1);
   EXPECT_EQ(bdr0_.find(bdr4_, 2), -1);
   EXPECT_EQ(bdr4_.find(bdr0_),     0);
   EXPECT_EQ(bdr4_.find(bdr0_, 2),  2);

   EXPECT_EQ(bdr4_.find(a),  0);
   EXPECT_EQ(bdr4_.find(b),  1);
   EXPECT_EQ(bdr4_.find(c),  2);
   EXPECT_EQ(bdr4_.find(d), -1);

   EXPECT_EQ(bdr4_.find(a, 0),  0);
   EXPECT_EQ(bdr4_.find(b, 0),  1);
   EXPECT_EQ(bdr4_.find(c, 0),  2);
   EXPECT_EQ(bdr4_.find(d, 0), -1);

   EXPECT_EQ(bdr4_.find(a, 1), -1);
   EXPECT_EQ(bdr4_.find(b, 1),  1);
   EXPECT_EQ(bdr4_.find(c, 1),  2);
   EXPECT_EQ(bdr4_.find(d, 1), -1);

   EXPECT_EQ(bdr4_.find(a, 4), -1);
   EXPECT_EQ(bdr4_.find(b, 4), -1);
   EXPECT_EQ(bdr4_.find(c, 4), -1);
   EXPECT_EQ(bdr4_.find(d, 4), -1);

   EXPECT_EQ(bdr4_.find(a, 8), -1);
   EXPECT_EQ(bdr4_.find(b, 8), -1);
   EXPECT_EQ(bdr4_.find(c, 8), -1);
   EXPECT_EQ(bdr4_.find(d, 8), -1);

   EXPECT_EQ(bdr4_.find(a.getRef(), 0),  0);
   EXPECT_EQ(bdr4_.find(b.getRef(), 0),  1);
   EXPECT_EQ(bdr4_.find(c.getRef(), 0),  2);
   EXPECT_EQ(bdr4_.find(d.getRef(), 0), -1);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(BinaryDataRefTest, Contains)
{
   BinaryData a = READHEX("12");
   BinaryData b = READHEX("34");
   BinaryData c = READHEX("abcd");
   BinaryData d = READHEX("ff");

   EXPECT_TRUE( bdr0_.contains(bdr0_));
   EXPECT_FALSE(bdr0_.contains(bdr4_));
   EXPECT_FALSE(bdr0_.contains(bdr4_, 2));

   EXPECT_TRUE( bdr4_.contains(a));
   EXPECT_TRUE( bdr4_.contains(b));
   EXPECT_TRUE( bdr4_.contains(c));
   EXPECT_FALSE(bdr4_.contains(d));

   EXPECT_TRUE( bdr4_.contains(a, 0));
   EXPECT_TRUE( bdr4_.contains(b, 0));
   EXPECT_TRUE( bdr4_.contains(c, 0));
   EXPECT_FALSE(bdr4_.contains(d, 0));

   EXPECT_FALSE(bdr4_.contains(a, 1));
   EXPECT_TRUE( bdr4_.contains(b, 1));
   EXPECT_TRUE( bdr4_.contains(c, 1));
   EXPECT_FALSE(bdr4_.contains(d, 1));

   EXPECT_FALSE(bdr4_.contains(a, 4));
   EXPECT_FALSE(bdr4_.contains(b, 4));
   EXPECT_FALSE(bdr4_.contains(c, 4));
   EXPECT_FALSE(bdr4_.contains(d, 4));

   EXPECT_FALSE(bdr4_.contains(a, 8));
   EXPECT_FALSE(bdr4_.contains(b, 8));
   EXPECT_FALSE(bdr4_.contains(c, 8));
   EXPECT_FALSE(bdr4_.contains(d, 8));

   EXPECT_TRUE( bdr4_.contains(a.getRef(), 0));
   EXPECT_TRUE( bdr4_.contains(b.getRef(), 0));
   EXPECT_TRUE( bdr4_.contains(c.getRef(), 0));
   EXPECT_FALSE(bdr4_.contains(d.getRef(), 0));
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(BinaryDataRefTest, StartsEndsWith)
{
   BinaryData a = READHEX("abcd");
   EXPECT_TRUE( bdr0_.startsWith(bdr0_));
   EXPECT_TRUE( bdr4_.startsWith(bdr0_));
   EXPECT_TRUE( bdr5_.startsWith(bdr4_));
   EXPECT_TRUE( bdr5_.startsWith(bdr5_));
   EXPECT_FALSE(bdr4_.startsWith(bdr5_));
   EXPECT_TRUE( bdr0_.startsWith(bdr0_));
   EXPECT_FALSE(bdr0_.startsWith(bdr4_));

   EXPECT_TRUE( bdr0_.startsWith(bd0_));
   EXPECT_TRUE( bdr4_.startsWith(bd0_));
   EXPECT_TRUE( bdr5_.startsWith(bd4_));
   EXPECT_TRUE( bdr5_.startsWith(bd5_));
   EXPECT_FALSE(bdr4_.startsWith(bd5_));
   EXPECT_TRUE( bdr0_.startsWith(bd0_));
   EXPECT_FALSE(bdr0_.startsWith(bd4_));
   EXPECT_FALSE(bdr5_.endsWith(a));
   EXPECT_TRUE( bdr4_.endsWith(a));
   EXPECT_FALSE(bdr0_.endsWith(a));
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(BinaryDataRefTest, Inequality)
{
   EXPECT_FALSE(bdr0_ < bdr0_);
   EXPECT_TRUE( bdr0_ < bdr4_);
   EXPECT_TRUE( bdr0_ < bdr5_);

   EXPECT_FALSE(bdr4_ < bdr0_);
   EXPECT_FALSE(bdr4_ < bdr4_);
   EXPECT_TRUE( bdr4_ < bdr5_);

   EXPECT_FALSE(bdr5_ < bdr0_);
   EXPECT_FALSE(bdr5_ < bdr4_);
   EXPECT_FALSE(bdr5_ < bdr5_);

   EXPECT_FALSE(bdr0_ < bd0_);
   EXPECT_TRUE( bdr0_ < bd4_);
   EXPECT_TRUE( bdr0_ < bd5_);

   EXPECT_FALSE(bdr4_ < bd0_);
   EXPECT_FALSE(bdr4_ < bd4_);
   EXPECT_TRUE( bdr4_ < bd5_);

   EXPECT_FALSE(bdr5_ < bd0_);
   EXPECT_FALSE(bdr5_ < bd4_);
   EXPECT_FALSE(bdr5_ < bd5_);

   EXPECT_FALSE(bdr0_ > bdr0_);
   EXPECT_TRUE( bdr4_ > bdr0_);
   EXPECT_TRUE( bdr5_ > bdr0_);

   EXPECT_FALSE(bdr0_ > bdr4_);
   EXPECT_FALSE(bdr4_ > bdr4_);
   EXPECT_TRUE( bdr5_ > bdr4_);

   EXPECT_FALSE(bdr0_ > bdr5_);
   EXPECT_FALSE(bdr4_ > bdr5_);
   EXPECT_FALSE(bdr5_ > bdr5_);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(BinaryDataRefTest, Equality)
{
   EXPECT_TRUE( bdr0_==bdr0_);
   EXPECT_TRUE( bdr4_==bdr4_);
   EXPECT_FALSE(bdr4_==bdr5_);
   EXPECT_TRUE( bdr0_!=bdr4_);
   EXPECT_TRUE( bdr0_!=bdr5_);
   EXPECT_TRUE( bdr4_!=bdr5_);
   EXPECT_FALSE(bdr4_!=bdr4_);

   EXPECT_TRUE( bdr0_==bd0_);
   EXPECT_TRUE( bdr4_==bd4_);
   EXPECT_FALSE(bdr4_==bd5_);
   EXPECT_TRUE( bdr0_!=bd4_);
   EXPECT_TRUE( bdr0_!=bd5_);
   EXPECT_TRUE( bdr4_!=bd5_);
   EXPECT_FALSE(bdr4_!=bd4_);
}

////////////////////////////////////////////////////////////////////////////////
////////////////////////////////////////////////////////////////////////////////
TEST(BitReadWriteTest, Writer8)
{
   BitPacker<uint8_t> bitp;

   //EXPECT_EQ( bitp.getValue(), 0);
   EXPECT_EQ( bitp.getBitsUsed(), 0ULL);
   EXPECT_EQ( bitp.getBinaryData(), READHEX("00"));

   bitp.putBit(true);
   //EXPECT_EQ( bitp.getValue(), 128);
   EXPECT_EQ( bitp.getBitsUsed(), 1ULL);
   EXPECT_EQ( bitp.getBinaryData(), READHEX("80"));

   bitp.putBit(false);
   //EXPECT_EQ( bitp.getValue(), 128);
   EXPECT_EQ( bitp.getBitsUsed(), 2ULL);
   EXPECT_EQ( bitp.getBinaryData(), READHEX("80"));

   bitp.putBit(true);
   //EXPECT_EQ( bitp.getValue(), 160);
   EXPECT_EQ( bitp.getBitsUsed(), 3ULL);
   EXPECT_EQ( bitp.getBinaryData(), READHEX("a0"));

   bitp.putBits(0, 2);
   //EXPECT_EQ( bitp.getValue(),  160);
   EXPECT_EQ( bitp.getBitsUsed(), 5ULL);
   EXPECT_EQ( bitp.getBinaryData(), READHEX("a0"));

   bitp.putBits(3, 3);
   //EXPECT_EQ( bitp.getValue(),  163);
   EXPECT_EQ( bitp.getBitsUsed(), 8ULL);
   EXPECT_EQ( bitp.getBinaryData(), READHEX("a3"));
}

////////////////////////////////////////////////////////////////////////////////
TEST(BitReadWriteTest, Writer16)
{
   BitPacker<uint16_t> bitp;

   //EXPECT_EQ( bitp.getValue(), 0);
   EXPECT_EQ( bitp.getBitsUsed(), 0ULL);
   EXPECT_EQ( bitp.getBinaryData(), READHEX("0000"));

   bitp.putBit(true);
   //EXPECT_EQ( bitp.getValue(), 0x8000);
   EXPECT_EQ( bitp.getBitsUsed(), 1ULL);
   EXPECT_EQ( bitp.getBinaryData(), READHEX("8000"));

   bitp.putBit(false);
   //EXPECT_EQ( bitp.getValue(), 0x8000);
   EXPECT_EQ( bitp.getBitsUsed(), 2ULL);
   EXPECT_EQ( bitp.getBinaryData(), READHEX("8000"));

   bitp.putBit(true);
   //EXPECT_EQ( bitp.getValue(), 0xa000);
   EXPECT_EQ( bitp.getBitsUsed(), 3ULL);
   EXPECT_EQ( bitp.getBinaryData(), READHEX("a000"));

   bitp.putBits(0, 2);
   //EXPECT_EQ( bitp.getValue(),  0xa000);
   EXPECT_EQ( bitp.getBitsUsed(), 5ULL);
   EXPECT_EQ( bitp.getBinaryData(), READHEX("a000"));

   bitp.putBits(3, 3);
   //EXPECT_EQ( bitp.getValue(),  0xa300);
   EXPECT_EQ( bitp.getBitsUsed(), 8ULL);
   EXPECT_EQ( bitp.getBinaryData(), READHEX("a300"));

   bitp.putBits(3, 8);
   //EXPECT_EQ( bitp.getValue(),  0xa303);
   EXPECT_EQ( bitp.getBitsUsed(), 16ULL);
   EXPECT_EQ( bitp.getBinaryData(), READHEX("a303"));
}

////////////////////////////////////////////////////////////////////////////////
TEST(BitReadWriteTest, Writer32)
{
   BitPacker<uint32_t> bitp;

   bitp.putBits(0xffffff00, 32);
   //EXPECT_EQ( bitp.getValue(),  0xffffff00);
   EXPECT_EQ( bitp.getBitsUsed(), 32ULL);
   EXPECT_EQ( bitp.getBinaryData(), READHEX("ffffff00"));
}

////////////////////////////////////////////////////////////////////////////////
TEST(BitReadWriteTest, Writer64)
{
   BitPacker<uint64_t> bitp;

   bitp.putBits(0xffffff00ffffffaaULL, 64);
   //EXPECT_EQ( bitp.getValue(),  0xffffff00ffffffaaULL);
   EXPECT_EQ( bitp.getBitsUsed(), 64ULL);
   EXPECT_EQ( bitp.getBinaryData(), READHEX("ffffff00ffffffaa"));

   BitPacker<uint64_t> bitp2;
   bitp2.putBits(0xff, 32);
   bitp2.putBits(0xff, 32);
   //EXPECT_EQ( bitp2.getValue(),  0x000000ff000000ffULL);
   EXPECT_EQ( bitp2.getBitsUsed(), 64ULL);
   EXPECT_EQ( bitp2.getBinaryData(), READHEX("000000ff000000ff"));
}

////////////////////////////////////////////////////////////////////////////////
TEST(BitReadWriteTest, Reader8)
{
   BitUnpacker<uint8_t> bitu;
   
   bitu.setValue(0xa3);
   EXPECT_TRUE( bitu.getBit());
   EXPECT_FALSE(bitu.getBit());
   EXPECT_TRUE( bitu.getBit());
   EXPECT_EQ(   bitu.getBits(2), 0);
   EXPECT_EQ(   bitu.getBits(3), 3);
}

////////////////////////////////////////////////////////////////////////////////
TEST(BitReadWriteTest, Reader16)
{
   BitUnpacker<uint16_t> bitu;
   
   bitu.setValue(0xa303);
   
   EXPECT_TRUE( bitu.getBit());
   EXPECT_FALSE(bitu.getBit());
   EXPECT_TRUE( bitu.getBit());
   EXPECT_EQ(   bitu.getBits(2), 0);
   EXPECT_EQ(   bitu.getBits(3), 3);
   EXPECT_EQ(   bitu.getBits(8), 3);
}

////////////////////////////////////////////////////////////////////////////////
TEST(BitReadWriteTest, Reader32)
{
   BitUnpacker<uint32_t> bitu(0xffffff00);
   EXPECT_EQ(bitu.getBits(32), 0xffffff00);
}

////////////////////////////////////////////////////////////////////////////////
TEST(BitReadWriteTest, Reader64)
{
   BitUnpacker<uint64_t> bitu(0xffffff00ffffffaaULL);
   EXPECT_EQ( bitu.getBits(64),  0xffffff00ffffffaaULL);
}

////////////////////////////////////////////////////////////////////////////////
TEST(BinaryReadWriteTest, Writer)
{
   BinaryData out = READHEX("01""0100""013200aa""ff00ff00ff00ff00"
      "ab""fdffff""fe013200aa""ffff00ff00ff00ff00");

   BinaryWriter bw;
   bw.put_uint8_t(1);                       EXPECT_EQ(bw.getSize(), 1ULL);
   bw.put_uint16_t(1);                      EXPECT_EQ(bw.getSize(), 3ULL);
   bw.put_uint32_t(0xaa003201);             EXPECT_EQ(bw.getSize(), 7ULL);
   bw.put_uint64_t(0x00ff00ff00ff00ffULL);  EXPECT_EQ(bw.getSize(), 15ULL);
   bw.put_var_int(0xab);                    EXPECT_EQ(bw.getSize(), 16ULL);
   bw.put_var_int(0xffff);                  EXPECT_EQ(bw.getSize(), 19ULL);
   bw.put_var_int(0xaa003201);              EXPECT_EQ(bw.getSize(), 24ULL);
   bw.put_var_int(0x00ff00ff00ff00ffULL);   EXPECT_EQ(bw.getSize(), 33ULL);

   EXPECT_EQ(bw.getData(), out);
   EXPECT_EQ(bw.getDataRef(), out.getRef());
}

////////////////////////////////////////////////////////////////////////////////
TEST(BinaryReadWriteTest, WriterEndian)
{
   BinaryData out = READHEX("01""0100""013200aa""ff00ff00ff00ff00"
      "ab""fdffff""fe013200aa""ffff00ff00ff00ff00");

   BinaryWriter bw;
   bw.put_uint8_t(1);                          EXPECT_EQ(bw.getSize(), 1ULL);
   bw.put_uint16_t(0x0100, BE);                EXPECT_EQ(bw.getSize(), 3ULL);
   bw.put_uint32_t(0x013200aa, BE);            EXPECT_EQ(bw.getSize(), 7ULL);
   bw.put_uint64_t(0xff00ff00ff00ff00ULL, BE); EXPECT_EQ(bw.getSize(), 15ULL);
   bw.put_var_int(0xab);                       EXPECT_EQ(bw.getSize(), 16ULL);
   bw.put_var_int(0xffff);                     EXPECT_EQ(bw.getSize(), 19ULL);
   bw.put_var_int(0xaa003201);                 EXPECT_EQ(bw.getSize(), 24ULL);
   bw.put_var_int(0x00ff00ff00ff00ffULL);      EXPECT_EQ(bw.getSize(), 33ULL);
   EXPECT_EQ(bw.getData(), out);
   EXPECT_EQ(bw.getDataRef(), out.getRef());

   BinaryWriter bw2;
   bw2.put_uint8_t(1);                          EXPECT_EQ(bw2.getSize(), 1ULL);
   bw2.put_uint16_t(0x0001, LE);                EXPECT_EQ(bw2.getSize(), 3ULL);
   bw2.put_uint32_t(0xaa003201, LE);            EXPECT_EQ(bw2.getSize(), 7ULL);
   bw2.put_uint64_t(0x00ff00ff00ff00ffULL, LE); EXPECT_EQ(bw2.getSize(), 15ULL);
   bw2.put_var_int(0xab);                       EXPECT_EQ(bw2.getSize(), 16ULL);
   bw2.put_var_int(0xffff);                     EXPECT_EQ(bw2.getSize(), 19ULL);
   bw2.put_var_int(0xaa003201);                 EXPECT_EQ(bw2.getSize(), 24ULL);
   bw2.put_var_int(0x00ff00ff00ff00ffULL);      EXPECT_EQ(bw2.getSize(), 33ULL);
   EXPECT_EQ(bw2.getData(), out);
   EXPECT_EQ(bw2.getDataRef(), out.getRef());
}

////////////////////////////////////////////////////////////////////////////////
TEST(BinaryReadWriteTest, Reader)
{
   BinaryData in = READHEX("01""0100""013200aa""ff00ff00ff00ff00"
      "ab""fdffff""fe013200aa""ffff00ff00ff00ff00");

   BinaryReader br(in);
   EXPECT_EQ(br.get_uint8_t(), 1ULL);
   EXPECT_EQ(br.get_uint16_t(), 1ULL);
   EXPECT_EQ(br.get_uint32_t(), 0xaa003201);
   EXPECT_EQ(br.get_uint64_t(), 0x00ff00ff00ff00ffULL);
   EXPECT_EQ(br.get_var_int(), 0xabULL);
   EXPECT_EQ(br.get_var_int(), 0xffffULL);
   EXPECT_EQ(br.get_var_int(), 0xaa003201ULL);
   EXPECT_EQ(br.get_var_int(), 0x00ff00ff00ff00ffULL);

   BinaryRefReader brr(in);
   EXPECT_EQ(brr.get_uint8_t(), 1ULL);
   EXPECT_EQ(brr.get_uint16_t(), 1ULL);
   EXPECT_EQ(brr.get_uint32_t(), 0xaa003201ULL);
   EXPECT_EQ(brr.get_uint64_t(), 0x00ff00ff00ff00ffULL);
   EXPECT_EQ(brr.get_var_int(), 0xabULL);
   EXPECT_EQ(brr.get_var_int(), 0xffffULL);
   EXPECT_EQ(brr.get_var_int(), 0xaa003201ULL);
   EXPECT_EQ(brr.get_var_int(), 0x00ff00ff00ff00ffULL);
}

////////////////////////////////////////////////////////////////////////////////
TEST(BinaryReadWriteTest, ReaderEndian)
{
   BinaryData in = READHEX("01""0100""013200aa""ff00ff00ff00ff00"
      "ab""fdffff""fe013200aa""ffff00ff00ff00ff00");

   BinaryReader br(in);
   auto val8 = br.get_uint8_t();
   EXPECT_EQ(val8, 1);

   auto val16 = br.get_uint16_t(LE);
   EXPECT_EQ(val16, 1);

   auto val32 = br.get_uint32_t(LE);
   EXPECT_EQ(val32, 0xaa003201);

   auto val64 = br.get_uint64_t(LE);
   EXPECT_EQ(val64, 0x00ff00ff00ff00ffULL);

   EXPECT_EQ(br.get_var_int(), 0xabULL);
   EXPECT_EQ(br.get_var_int(), 0xffffULL);
   EXPECT_EQ(br.get_var_int(), 0xaa003201ULL);
   EXPECT_EQ(br.get_var_int(), 0x00ff00ff00ff00ffULL);

   BinaryRefReader brr(in);
   val8 = brr.get_uint8_t();
   EXPECT_EQ(val8, 1);

   val16 = brr.get_uint16_t(LE);
   EXPECT_EQ(val16, 1ULL);

   val32 = brr.get_uint32_t(LE);
   EXPECT_EQ(val32, 0xaa003201ULL);

   val64 = brr.get_uint64_t(LE);
   EXPECT_EQ(val64, 0x00ff00ff00ff00ffULL);
   EXPECT_EQ(brr.get_var_int(), 0xabULL);
   EXPECT_EQ(brr.get_var_int(), 0xffffULL);
   EXPECT_EQ(brr.get_var_int(), 0xaa003201ULL);
   EXPECT_EQ(brr.get_var_int(), 0x00ff00ff00ff00ffULL);

   BinaryReader br2(in);
   EXPECT_EQ(br2.get_uint8_t(), 1);
   EXPECT_EQ(br2.get_uint16_t(ENDIAN_LITTLE), 1);
   EXPECT_EQ(br2.get_uint32_t(ENDIAN_LITTLE), 0xaa003201);
   EXPECT_EQ(br2.get_uint64_t(ENDIAN_LITTLE), 0x00ff00ff00ff00ffULL);
   EXPECT_EQ(br2.get_var_int(), 0xabULL);
   EXPECT_EQ(br2.get_var_int(), 0xffffULL);
   EXPECT_EQ(br2.get_var_int(), 0xaa003201ULL);
   EXPECT_EQ(br2.get_var_int(), 0x00ff00ff00ff00ffULL);

   BinaryRefReader brr2(in);
   EXPECT_EQ(brr2.get_uint8_t(), 1);
   EXPECT_EQ(brr2.get_uint16_t(ENDIAN_LITTLE), 1);
   EXPECT_EQ(brr2.get_uint32_t(ENDIAN_LITTLE), 0xaa003201);
   EXPECT_EQ(brr2.get_uint64_t(ENDIAN_LITTLE), 0x00ff00ff00ff00ffULL);
   EXPECT_EQ(brr2.get_var_int(), 0xabULL);
   EXPECT_EQ(brr2.get_var_int(), 0xffffULL);
   EXPECT_EQ(brr2.get_var_int(), 0xaa003201ULL);
   EXPECT_EQ(brr2.get_var_int(), 0x00ff00ff00ff00ffULL);

   BinaryReader brBE(in);
   EXPECT_EQ(brBE.get_uint8_t(), 1);
   EXPECT_EQ(brBE.get_uint16_t(BE), 0x0100);
   EXPECT_EQ(brBE.get_uint32_t(BE), 0x013200aaULL);
   EXPECT_EQ(brBE.get_uint64_t(BE), 0xff00ff00ff00ff00ULL);
   EXPECT_EQ(brBE.get_var_int(), 0xabULL);
   EXPECT_EQ(brBE.get_var_int(), 0xffffULL);
   EXPECT_EQ(brBE.get_var_int(), 0xaa003201ULL);
   EXPECT_EQ(brBE.get_var_int(), 0x00ff00ff00ff00ffULL);

   BinaryRefReader brrBE(in);
   EXPECT_EQ(brrBE.get_uint8_t(), 1);
   EXPECT_EQ(brrBE.get_uint16_t(BE), 0x0100);
   EXPECT_EQ(brrBE.get_uint32_t(BE), 0x013200aaULL);
   EXPECT_EQ(brrBE.get_uint64_t(BE), 0xff00ff00ff00ff00ULL);
   EXPECT_EQ(brrBE.get_var_int(), 0xabULL);
   EXPECT_EQ(brrBE.get_var_int(), 0xffffULL);
   EXPECT_EQ(brrBE.get_var_int(), 0xaa003201ULL);
   EXPECT_EQ(brrBE.get_var_int(), 0x00ff00ff00ff00ffULL);

   BinaryReader brBE2(in);
   EXPECT_EQ(brBE2.get_uint8_t(), 1);
   EXPECT_EQ(brBE2.get_uint16_t(ENDIAN_BIG), 0x0100);
   EXPECT_EQ(brBE2.get_uint32_t(ENDIAN_BIG), 0x013200aaULL);
   EXPECT_EQ(brBE2.get_uint64_t(ENDIAN_BIG), 0xff00ff00ff00ff00ULL);
   EXPECT_EQ(brBE2.get_var_int(), 0xabULL);
   EXPECT_EQ(brBE2.get_var_int(), 0xffffULL);
   EXPECT_EQ(brBE2.get_var_int(), 0xaa003201ULL);
   EXPECT_EQ(brBE2.get_var_int(), 0x00ff00ff00ff00ffULL);

   BinaryRefReader brrBE2(in);
   EXPECT_EQ(brrBE2.get_uint8_t(), 1);
   EXPECT_EQ(brrBE2.get_uint16_t(ENDIAN_BIG), 0x0100);
   EXPECT_EQ(brrBE2.get_uint32_t(ENDIAN_BIG), 0x013200aaULL);
   EXPECT_EQ(brrBE2.get_uint64_t(ENDIAN_BIG), 0xff00ff00ff00ff00ULL);
   EXPECT_EQ(brrBE2.get_var_int(), 0xabULL);
   EXPECT_EQ(brrBE2.get_var_int(), 0xffffULL);
   EXPECT_EQ(brrBE2.get_var_int(), 0xaa003201ULL);
   EXPECT_EQ(brrBE2.get_var_int(), 0x00ff00ff00ff00ffULL);
}

////////////////////////////////////////////////////////////////////////////////
TEST(BinaryReadWriteTest, Reader_DataRefPastEnd)
{
   //get_BinaryDataRef moved the position past the end when there weren't
   //enough bytes left, the next read then started out of bounds
   BinaryData in = READHEX("0102030405");
   BinaryReader br(in);
   EXPECT_EQ(br.get_uint8_t(), 1);
   EXPECT_THROW(br.get_BinaryDataRef(8), std::runtime_error);
   EXPECT_EQ(br.getSizeRemaining(), 4U);
   EXPECT_EQ(br.get_BinaryDataRef(4), READHEX("02030405"));
   EXPECT_EQ(br.getSizeRemaining(), 0U);
}

////////////////////////////////////////////////////////////////////////////////
////////////////////////////////////////////////////////////////////////////////
class BtcUtilsTest : public ::testing::Test
{
protected:
   void SetUp() override
   {
      homedir_ = std::filesystem::path("./fakehomedir");
      FileUtils::removeDirectory(homedir_);
      std::filesystem::create_directory(homedir_);

      Armory::Config::parseArgs({
         "--datadir=./fakehomedir",
         "--offline" },
         Armory::Config::ProcessType::DB);

      rawHead_ = READHEX(
         "010000001d8f4ec0443e1f19f305e488c1085c95de7cc3fd25e0d2c5bb5d0000"
         "000000009762547903d36881a86751f3f5049e23050113f779735ef82734ebf0"
         "b4450081d8c8c84db3936a1a334b035b");
      headHashLE_ = READHEX(
         "1195e67a7a6d0674bbd28ae096d602e1f038c8254b49dfe79d47000000000000");
      headHashBE_ = READHEX(
         "000000000000479de7df494b25c838f0e102d696e08ad2bb74066d7a7ae69511");

      satoshiPubKey_ = READHEX( "04"
         "fc9702847840aaf195de8442ebecedf5b095cdbb9bc716bda9110971b28a49e0"
         "ead8564ff0db22209e0374782c093bb899692d524e9d6a6956e7c5ecbcd68284");
      satoshiHash160_ = READHEX("65a4358f4691660849d9f235eb05f11fabbd69fa");

      prevHashCB_  = READHEX(
         "0000000000000000000000000000000000000000000000000000000000000000");
      prevHashReg_ = READHEX(
         "894862e362905c6075074d9ec4b4e2dc34720089b1e9ef4738ee1b13f3bdcdb7");
   }

   virtual void TearDown(void)
   {
      FileUtils::removeDirectory(homedir_);
      Armory::Config::reset();
   }

   BinaryData rawHead_;
   BinaryData headHashLE_;
   BinaryData headHashBE_;

   BinaryData satoshiPubKey_;
   BinaryData satoshiHash160_;

   BinaryData prevHashCB_;
   BinaryData prevHashReg_;

   std::filesystem::path homedir_;
};

////////////////////////////////////////////////////////////////////////////////
TEST_F(BtcUtilsTest, ReadVarInt)
{
   BinaryData vi0 = READHEX("00");
   BinaryData vi1 = READHEX("21");
   BinaryData vi3 = READHEX("fdff00");
   BinaryData vi5 = READHEX("fe00000100");
   BinaryData vi9 = READHEX("ff0010a5d4e8000000");

   uint64_t v = 0;
   uint64_t w = 33;
   uint64_t x = 255;
   uint64_t y = 65536;
   uint64_t z = 1000000000000ULL;

   BinaryRefReader brr;
   pair<uint64_t, uint8_t> a;

   brr.setNewData(vi0);
   a.first = BtcUtils::readVarInt(brr.getCurrPtr(), brr.getSizeRemaining(), a.second);
   EXPECT_EQ(a.first,   v);
   EXPECT_EQ(a.second,  1);

   brr.setNewData(vi1);
   a.first = BtcUtils::readVarInt(brr.getCurrPtr(), brr.getSizeRemaining(), a.second);
   EXPECT_EQ(a.first,   w);
   EXPECT_EQ(a.second,  1);

   brr.setNewData(vi3);
   a.first = BtcUtils::readVarInt(brr.getCurrPtr(), brr.getSizeRemaining(), a.second);
   EXPECT_EQ(a.first,   x);
   EXPECT_EQ(a.second,  3);

   brr.setNewData(vi5);
   a.first = BtcUtils::readVarInt(brr.getCurrPtr(), brr.getSizeRemaining(), a.second);
   EXPECT_EQ(a.first,   y);
   EXPECT_EQ(a.second,  5);

   brr.setNewData(vi9);
   a.first = BtcUtils::readVarInt(brr.getCurrPtr(), brr.getSizeRemaining(), a.second);
   EXPECT_EQ(a.first,   z);
   EXPECT_EQ(a.second,  9);

   // Just the length
   EXPECT_EQ(BtcUtils::readVarIntLength(vi0.getPtr()), 1ULL);
   EXPECT_EQ(BtcUtils::readVarIntLength(vi1.getPtr()), 1ULL);
   EXPECT_EQ(BtcUtils::readVarIntLength(vi3.getPtr()), 3ULL);
   EXPECT_EQ(BtcUtils::readVarIntLength(vi5.getPtr()), 5ULL);
   EXPECT_EQ(BtcUtils::readVarIntLength(vi9.getPtr()), 9ULL);

   EXPECT_EQ(BtcUtils::calcVarIntSize(v), 1ULL);
   EXPECT_EQ(BtcUtils::calcVarIntSize(w), 1ULL);
   EXPECT_EQ(BtcUtils::calcVarIntSize(x), 3ULL);
   EXPECT_EQ(BtcUtils::calcVarIntSize(y), 5ULL);
   EXPECT_EQ(BtcUtils::calcVarIntSize(z), 9ULL);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(BtcUtilsTest, Num2Str)
{
   EXPECT_EQ(BtcUtils::numToStrWCommas(0),         string("0"));
   EXPECT_EQ(BtcUtils::numToStrWCommas(100),       string("100"));
   EXPECT_EQ(BtcUtils::numToStrWCommas(-100),      string("-100"));
   EXPECT_EQ(BtcUtils::numToStrWCommas(999),       string("999"));
   EXPECT_EQ(BtcUtils::numToStrWCommas(1234),      string("1,234"));
   EXPECT_EQ(BtcUtils::numToStrWCommas(-1234),     string("-1,234"));
   EXPECT_EQ(BtcUtils::numToStrWCommas(12345678),  string("12,345,678"));
   EXPECT_EQ(BtcUtils::numToStrWCommas(-12345678), string("-12,345,678"));
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(BtcUtilsTest, PackBits)
{
   list<bool>::iterator iter, iter2;
   list<bool> bitList;

   bitList = BtcUtils::UnpackBits( READHEX("00"), 0);
   EXPECT_EQ(bitList.size(), 0ULL);

   bitList = BtcUtils::UnpackBits( READHEX("00"), 3);
   EXPECT_EQ(bitList.size(), 3ULL);
   iter = bitList.begin(); 
   EXPECT_FALSE(*iter);  iter++;
   EXPECT_FALSE(*iter);  iter++;
   EXPECT_FALSE(*iter);  iter++;
   
   
   bitList = BtcUtils::UnpackBits( READHEX("00"), 8);
   EXPECT_EQ(bitList.size(), 8ULL);
   iter = bitList.begin(); 
   EXPECT_FALSE(*iter);  iter++;
   EXPECT_FALSE(*iter);  iter++;
   EXPECT_FALSE(*iter);  iter++;
   EXPECT_FALSE(*iter);  iter++;
   EXPECT_FALSE(*iter);  iter++;
   EXPECT_FALSE(*iter);  iter++;
   EXPECT_FALSE(*iter);  iter++;
   EXPECT_FALSE(*iter);  iter++;

   bitList = BtcUtils::UnpackBits( READHEX("017f"), 8);
   EXPECT_EQ(bitList.size(), 8ULL);
   iter = bitList.begin(); 
   EXPECT_FALSE(*iter);  iter++;
   EXPECT_FALSE(*iter);  iter++;
   EXPECT_FALSE(*iter);  iter++;
   EXPECT_FALSE(*iter);  iter++;
   EXPECT_FALSE(*iter);  iter++;
   EXPECT_FALSE(*iter);  iter++;
   EXPECT_FALSE(*iter);  iter++;
   EXPECT_TRUE( *iter);  iter++;


   bitList = BtcUtils::UnpackBits( READHEX("017f"), 12);
   EXPECT_EQ(bitList.size(), 12ULL);
   iter = bitList.begin(); 
   EXPECT_FALSE(*iter);  iter++;
   EXPECT_FALSE(*iter);  iter++;
   EXPECT_FALSE(*iter);  iter++;
   EXPECT_FALSE(*iter);  iter++;
   EXPECT_FALSE(*iter);  iter++;
   EXPECT_FALSE(*iter);  iter++;
   EXPECT_FALSE(*iter);  iter++;
   EXPECT_TRUE( *iter);  iter++;
   EXPECT_FALSE(*iter);  iter++;
   EXPECT_TRUE( *iter);  iter++;
   EXPECT_TRUE( *iter);  iter++;
   EXPECT_TRUE( *iter);  iter++;

   bitList = BtcUtils::UnpackBits( READHEX("017f"), 16);
   EXPECT_EQ(bitList.size(), 16ULL);
   iter = bitList.begin(); 
   EXPECT_FALSE(*iter);  iter++;
   EXPECT_FALSE(*iter);  iter++;
   EXPECT_FALSE(*iter);  iter++;
   EXPECT_FALSE(*iter);  iter++;
   EXPECT_FALSE(*iter);  iter++;
   EXPECT_FALSE(*iter);  iter++;
   EXPECT_FALSE(*iter);  iter++;
   EXPECT_TRUE( *iter);  iter++;
   EXPECT_FALSE(*iter);  iter++;
   EXPECT_TRUE( *iter);  iter++;
   EXPECT_TRUE( *iter);  iter++;
   EXPECT_TRUE( *iter);  iter++;
   EXPECT_TRUE( *iter);  iter++;
   EXPECT_TRUE( *iter);  iter++;
   EXPECT_TRUE( *iter);  iter++;
   EXPECT_TRUE( *iter);  iter++;


   BinaryData packed;
   packed = BtcUtils::PackBits(bitList);
   EXPECT_EQ(packed, READHEX("017f"));

   bitList = BtcUtils::UnpackBits( READHEX("017f"), 12);
   packed = BtcUtils::PackBits(bitList);
   EXPECT_EQ(packed, READHEX("0170"));
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(BtcUtilsTest, SimpleHash)
{
   BinaryData hashOut;

   // sha256(sha256(X))
   BtcUtils::getHash256(rawHead_.getPtr(), rawHead_.getSize(), hashOut);
   EXPECT_EQ(hashOut, headHashLE_);
   EXPECT_EQ(hashOut, headHashBE_.copySwapEndian());

   BtcUtils::getHash256(rawHead_.getPtr(), rawHead_.getSize(), hashOut);
   EXPECT_EQ(hashOut, headHashLE_);
   EXPECT_EQ(hashOut, headHashBE_.copySwapEndian());

   hashOut = BtcUtils::getHash256(rawHead_.getPtr(), rawHead_.getSize());
   EXPECT_EQ(hashOut, headHashLE_);

   BtcUtils::getHash256(rawHead_, hashOut);
   EXPECT_EQ(hashOut, headHashLE_);

   BtcUtils::getHash256(rawHead_.getRef(), hashOut);
   EXPECT_EQ(hashOut, headHashLE_);

   hashOut = BtcUtils::getHash256(rawHead_);
   EXPECT_EQ(hashOut, headHashLE_);

   // ripemd160(sha256(X))
   BtcUtils::getHash160(satoshiPubKey_.getPtr(), satoshiPubKey_.getSize(), hashOut);
   EXPECT_EQ(hashOut, satoshiHash160_);

   BtcUtils::getHash160(satoshiPubKey_.getPtr(), satoshiPubKey_.getSize(), hashOut);
   EXPECT_EQ(hashOut, satoshiHash160_);

   hashOut = BtcUtils::getHash160(satoshiPubKey_.getPtr(), satoshiPubKey_.getSize());
   EXPECT_EQ(hashOut, satoshiHash160_);

   BtcUtils::getHash160(satoshiPubKey_, hashOut);
   EXPECT_EQ(hashOut, satoshiHash160_);

   BtcUtils::getHash160(satoshiPubKey_.getRef(), hashOut);
   EXPECT_EQ(hashOut, satoshiHash160_);

   hashOut = BtcUtils::getHash160(satoshiPubKey_);
   EXPECT_EQ(hashOut, satoshiHash160_);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(BtcUtilsTest, BotchedArmoryHMAC)
{
   auto sha_abcd = READHEX("88d4266fd4e6338d13b845fcf289579d209c897823b9217da3e161936f031589");
   auto sha_efgh = READHEX("e5e088a0b66163a0a26a5e053d2a4496dc16ab6e0e3dd1adf2d16aa84a078c9d");
   auto hmac_1 = READHEX("edd2c945dc57a5eecdb4dbb2db8ae4f33f9669046e47acb517c8f6bcdf6ee591");

   auto abcd = BinaryData::fromString("abcd"sv);
   auto efgh = BinaryData::fromString("efgh"sv);

   EXPECT_EQ(BtcUtils::getSha256(abcd), sha_abcd);
   EXPECT_EQ(BtcUtils::getSha256(efgh), sha_efgh);
   EXPECT_EQ(BtcUtils::getBotchedArmoryHMAC256(abcd, efgh), hmac_1);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(BtcUtilsTest, TxOutScriptID_Hash160)
{
   //TXOUT_SCRIPT_STDHASH160,
   //TXOUT_SCRIPT_STDPUBKEY65,
   //TXOUT_SCRIPT_STDPUBKEY33,
   //TXOUT_SCRIPT_MULTISIG,
   //TXOUT_SCRIPT_P2SH,
   //TXOUT_SCRIPT_NONSTANDARD,

   BinaryData script = READHEX("76a914a134408afa258a50ed7a1d9817f26b63cc9002cc88ac");
   BinaryData a160   = READHEX(  "a134408afa258a50ed7a1d9817f26b63cc9002cc");
   BinaryData unique = READHEX("00a134408afa258a50ed7a1d9817f26b63cc9002cc");
   auto scrType = BtcUtils::getTxOutScriptType(script);
   EXPECT_EQ(scrType, TxOutScriptType::STDHASH160);
   EXPECT_EQ(BtcUtils::getTxOutRecipientAddr(script), a160);
   EXPECT_EQ(BtcUtils::getTxOutRecipientAddr(script, scrType), a160);
   EXPECT_EQ(BtcUtils::getTxOutScrAddr(script), unique);
   EXPECT_EQ(BtcUtils::getTxOutScrAddr(script, scrType), unique);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(BtcUtilsTest, TxOutScriptID_PubKey65)
{
   BinaryData script = READHEX(
      "4104b0bd634234abbb1ba1e986e884185c61cf43e001f9137f23c2c409273eb1"
      "6e6537a576782eba668a7ef8bd3b3cfb1edb7117ab65129b8a2e681f3c1e0908ef7bac");
   BinaryData a160   = READHEX(  "e24b86bff5112623ba67c63b6380636cbdf1a66d");
   BinaryData unique = READHEX("00e24b86bff5112623ba67c63b6380636cbdf1a66d");
   auto scrType = BtcUtils::getTxOutScriptType(script);
   EXPECT_EQ(scrType, TxOutScriptType::STDPUBKEY65);
   EXPECT_EQ(BtcUtils::getTxOutRecipientAddr(script), a160);
   EXPECT_EQ(BtcUtils::getTxOutRecipientAddr(script, scrType), a160);
   EXPECT_EQ(BtcUtils::getTxOutScrAddr(script), unique);
   EXPECT_EQ(BtcUtils::getTxOutScrAddr(script, scrType), unique);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(BtcUtilsTest, TxOutScriptID_PubKey33)
{
   BinaryData script = READHEX(
      "21024005c945d86ac6b01fb04258345abea7a845bd25689edb723d5ad4068ddd3036ac");
   BinaryData a160   = READHEX(  "0c1b83d01d0ffb2bccae606963376cca3863a7ce");
   BinaryData unique = READHEX("000c1b83d01d0ffb2bccae606963376cca3863a7ce");
   auto scrType = BtcUtils::getTxOutScriptType(script);
   EXPECT_EQ(scrType, TxOutScriptType::STDPUBKEY33);
   EXPECT_EQ(BtcUtils::getTxOutRecipientAddr(script), a160);
   EXPECT_EQ(BtcUtils::getTxOutRecipientAddr(script, scrType), a160);
   EXPECT_EQ(BtcUtils::getTxOutScrAddr(script), unique);
   EXPECT_EQ(BtcUtils::getTxOutScrAddr(script, scrType), unique);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(BtcUtilsTest, TxOutScriptID_NonStd)
{
   // This was from block 150951 which was erroneously produced by MagicalTux
   // This is not only non-standard, it's non-spendable
   BinaryData script = READHEX("76a90088ac");
   BinaryData a160   = BtcUtils::BadAddress;
   BinaryData unique = READHEX("ff") + BtcUtils::getHash160(READHEX("76a90088ac"));
   auto scrType = BtcUtils::getTxOutScriptType(script);
   EXPECT_EQ(scrType, TxOutScriptType::NONSTANDARD);
   EXPECT_EQ(BtcUtils::getTxOutRecipientAddr(script), a160);
   EXPECT_EQ(BtcUtils::getTxOutRecipientAddr(script, scrType), a160);
   EXPECT_EQ(BtcUtils::getTxOutScrAddr(script), unique);
   EXPECT_EQ(BtcUtils::getTxOutScrAddr(script, scrType), unique);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(BtcUtilsTest, TxOutScriptID_P2SH)
{
   // P2SH script from tx: 4ac04b4830d115eb9a08f320ef30159cc107dfb72b29bbc2f370093f962397b4 (TxOut: 1)
   // Spent in tx:         fd16d6bbf1a3498ca9777b9d31ceae883eb8cb6ede1fafbdd218bae107de66fe (TxIn: 1)
   // P2SH address:        3Lip6sxQymNr9LD2cAVp6wLrw8xdKBdYFG
   // Hash160:             d0c15a7d41500976056b3345f542d8c944077c8a
   BinaryData script = READHEX("a914d0c15a7d41500976056b3345f542d8c944077c8a87"); // send to P2SH
   BinaryData a160 =   READHEX(  "d0c15a7d41500976056b3345f542d8c944077c8a");
   BinaryData unique = READHEX("05d0c15a7d41500976056b3345f542d8c944077c8a");
   auto scrType = BtcUtils::getTxOutScriptType(script);
   EXPECT_EQ(scrType, TxOutScriptType::P2SH);
   EXPECT_EQ(BtcUtils::getTxOutRecipientAddr(script), a160);
   EXPECT_EQ(BtcUtils::getTxOutRecipientAddr(script, scrType), a160);
   EXPECT_EQ(BtcUtils::getTxOutScrAddr(script), unique);
   EXPECT_EQ(BtcUtils::getTxOutScrAddr(script, scrType), unique);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(BtcUtilsTest, TxOutScriptID_Multisig)
{
   BinaryData script = READHEX(
      "5221034758cefcb75e16e4dfafb32383b709fa632086ea5ca982712de6add93"
      "060b17a2103fe96237629128a0ae8c3825af8a4be8fe3109b16f62af19cec0b1"
      "eb93b8717e252ae");
   BinaryData pub1   = READHEX(
      "034758cefcb75e16e4dfafb32383b709fa632086ea5ca982712de6add93060b17a");
   BinaryData pub2   = READHEX(
      "03fe96237629128a0ae8c3825af8a4be8fe3109b16f62af19cec0b1eb93b8717e2");
   BinaryData addr1  = READHEX("b3348abf9dd2d1491359f937e2af64b1bb6d525a");
   BinaryData addr2  = READHEX("785652a6b8e721e80ffa353e5dfd84f0658284a9");
   BinaryData a160   = BtcUtils::BadAddress;
   BinaryData unique = READHEX(
      "fe0202785652a6b8e721e80ffa353e5dfd84f0658284a9b3348abf9dd2d14913"
      "59f937e2af64b1bb6d525a");

   auto scrType = BtcUtils::getTxOutScriptType(script);
   EXPECT_EQ(scrType, TxOutScriptType::MULTISIG);
   EXPECT_EQ(BtcUtils::getTxOutRecipientAddr(script), a160);
   EXPECT_EQ(BtcUtils::getTxOutRecipientAddr(script, scrType), a160);
   EXPECT_EQ(BtcUtils::getTxOutScrAddr(script), unique);
   EXPECT_EQ(BtcUtils::getTxOutScrAddr(script, scrType), unique);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(BtcUtilsTest, TxOutScriptID_MultiList)
{
   BinaryData script = READHEX(
      "5221034758cefcb75e16e4dfafb32383b709fa632086ea5ca982712de6add930"
      "60b17a2103fe96237629128a0ae8c3825af8a4be8fe3109b16f62af19cec0b1e"
      "b93b8717e252ae");
   BinaryData addr0  = READHEX("785652a6b8e721e80ffa353e5dfd84f0658284a9");
   BinaryData addr1  = READHEX("b3348abf9dd2d1491359f937e2af64b1bb6d525a");
   BinaryData a160   = BtcUtils::BadAddress;
   BinaryData unique = READHEX(
      "fe0202785652a6b8e721e80ffa353e5dfd84f0658284a9b3348abf9dd2d14913"
      "59f937e2af64b1bb6d525a");

   BinaryData pub0 = READHEX(
      "034758cefcb75e16e4dfafb32383b709fa632086ea5ca982712de6add93060b17a");
   BinaryData pub1 = READHEX(
      "03fe96237629128a0ae8c3825af8a4be8fe3109b16f62af19cec0b1eb93b8717e2");

   vector<BinaryData> a160List;
   uint32_t M;

   M = BtcUtils::getMultisigAddrList(script, a160List);
   EXPECT_EQ(M, 2ULL);
   EXPECT_EQ(a160List.size(), 2ULL); // N

   EXPECT_EQ(a160List[0], addr0);
   EXPECT_EQ(a160List[1], addr1);

   vector<BinaryData> pkList;
   M = BtcUtils::getMultisigPubKeyList(script, pkList);
   EXPECT_EQ(M, 2ULL);
   EXPECT_EQ(pkList.size(), 2ULL); // N

   EXPECT_EQ(pkList[0], pub0);
   EXPECT_EQ(pkList[1], pub1);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(BtcUtilsTest, TxOutScriptID_TruncatedMultisig)
{
   /*
   OP_1 <33 bytes> that ends in OP_2 OP_CHECKMULTISIG: consensus valid, not
   standard. It looks like a 1-of-2 multisig with a single key, the scanner
   gets its scrAddr for every output of every block it scans.
   */
   BinaryData script = READHEX(
      "5121021111111111111111111111111111111111111111111111111111111111"
      "1152ae");

   vector<BinaryData> pkList;
   EXPECT_EQ(BtcUtils::getMultisigPubKeyList(script, pkList), 0);
   EXPECT_TRUE(pkList.empty());
   EXPECT_FALSE(BtcUtils::isMultisigScript(script));

   //classified as non-standard, with a scrAddr like any other
   //non-standard output
   auto scrType = BtcUtils::getTxOutScriptType(script);
   EXPECT_EQ(scrType, TxOutScriptType::NONSTANDARD);
   BinaryData scrAddr;
   EXPECT_NO_THROW(scrAddr = BtcUtils::getTxOutScrAddr(script));
   EXPECT_EQ(scrAddr, BtcUtils::getTxOutScrAddr(script, scrType));
   ASSERT_FALSE(scrAddr.empty());
   EXPECT_EQ(scrAddr[0], (uint8_t)ScriptPrefix::NONSTD);

   //in a tx output
   BinaryWriter txout;
   txout.put_uint64_t(1000);
   txout.put_var_int(script.getSize());
   txout.put_BinaryData(script);
   TxOut txOut(txout.getData().getRef());
   EXPECT_EQ(txOut.getScriptType(), TxOutScriptType::NONSTANDARD);
   EXPECT_EQ(txOut.getScript(), script);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(BtcUtilsTest, TxInScriptID_TruncatedMultisig)
{
   /*
   getTxInScriptType runs the last push of a txin script through
   getTxOutScriptType: a scriptSig whose last push is the script above
   threw the same way, from any TxIn copy of such a txin
   */
   BinaryData scriptSig = READHEX("23"
      "5121021111111111111111111111111111111111111111111111111111111111"
      "1152ae");
   EXPECT_EQ(BtcUtils::getTxInScriptType(scriptSig, prevHashReg_),
      TxInScriptType::NONSTANDARD);

   BinaryWriter txin;
   txin.put_BinaryData(prevHashReg_);
   txin.put_uint32_t(0);
   txin.put_var_int(scriptSig.getSize());
   txin.put_BinaryData(scriptSig);
   txin.put_uint32_t(UINT32_MAX);
   TxIn txIn(txin.getData().getRef(), txin.getSize());
   EXPECT_EQ(txIn.getScriptType(), TxInScriptType::NONSTANDARD);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(BtcUtilsTest, MultisigPubKeyList_ShortScript)
{
   //scripts too short to hold M, N and OP_CHECKMULTISIG
   for (const auto& hexStr : { "", "ae", "52ae" }) {
      vector<BinaryData> pkList;
      BinaryData script = READHEX(hexStr);
      EXPECT_EQ(BtcUtils::getMultisigPubKeyList(script, pkList), 0)
         << "script: " << hexStr;
      EXPECT_TRUE(pkList.empty());
   }
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(BtcUtilsTest, TxInScriptID_StdUncompr)
{
   BinaryData script = READHEX(
      "493046022100b9daf2733055be73ae00ee0c5d78ca639d554fe779f163396c1a"
      "39b7913e7eac02210091f0deeb2e510c74354afb30cc7d8fbac81b1ca8b39406"
      "13379adc41a6ffd226014104b1537fa5bc2242d25ebf54f31e76ebabe0b3de4a"
      "4dccd9004f058d6c2caa5d31164252e1e04e5df627fae7adec27fa9d40c271fc"
      "4d30ff375ef6b26eba192bac");
   BinaryData a160 = READHEX("c42a8290196b2c5bcb35471b45aa0dc096baed5e");
   BinaryData prevHash = prevHashReg_;

   auto scrType = BtcUtils::getTxInScriptType( script, prevHash);
   EXPECT_EQ(scrType, TxInScriptType::STDUNCOMPR);
   EXPECT_EQ(BtcUtils::getTxInAddr(script, prevHash), a160);
   EXPECT_EQ(BtcUtils::getTxInAddr(script, prevHash, scrType), a160);
   EXPECT_EQ(BtcUtils::getTxInAddrFromType(script,  scrType), a160);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(BtcUtilsTest, TxInScriptID_StdCompr)
{
   BinaryData script = READHEX(
      "47304402205299224886e5e3402b0e9fa3527bcfe1d73c4e2040f18de8dd17f1"
      "16e3365a1102202590dcc16c4b711daae6c37977ba579ca65bcaa8fba2bd7168"
      "a984be727ccf7a01210315122ff4d41d9fe3538a0a8c6c7f813cf12a901069a4"
      "3d6478917246dc92a782");
   BinaryData a160 = READHEX("03214fc1433a287e964d6c4242093c34e4ed0001");
   BinaryData prevHash = prevHashReg_;

   auto scrType = BtcUtils::getTxInScriptType(script, prevHash);
   EXPECT_EQ(scrType, TxInScriptType::STDCOMPR);
   EXPECT_EQ(BtcUtils::getTxInAddr(script, prevHash), a160);
   EXPECT_EQ(BtcUtils::getTxInAddr(script, prevHash, scrType), a160);
   EXPECT_EQ(BtcUtils::getTxInAddrFromType(script,  scrType), a160);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(BtcUtilsTest, TxInScriptID_Coinbase)
{
   BinaryData script = READHEX(
      "0310920304000071c3124d696e656420627920425443204775696c640800b75f950e000000");
   BinaryData a160 =  BtcUtils::BadAddress;
   BinaryData prevHash = prevHashCB_;

   auto scrType = BtcUtils::getTxInScriptType(script, prevHash);
   EXPECT_EQ(scrType, TxInScriptType::COINBASE);
   EXPECT_EQ(BtcUtils::getTxInAddr(script, prevHash), a160);
   EXPECT_EQ(BtcUtils::getTxInAddr(script, prevHash, scrType), a160);
   EXPECT_EQ(BtcUtils::getTxInAddrFromType(script,  scrType), a160);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(BtcUtilsTest, TxInScriptID_SpendPubKey)
{
   BinaryData script = READHEX(
      "47304402201ffc44394e5a3dd9c8b55bdc12147e18574ac945d15dac026793bf"
      "3b8ff732af022035fd832549b5176126f735d87089c8c1c1319447a458a09818"
      "e173eaf0c2eef101");
   BinaryData a160 =  BtcUtils::BadAddress;
   BinaryData prevHash = prevHashReg_;

   auto scrType = BtcUtils::getTxInScriptType(script, prevHash);
   EXPECT_EQ(scrType, TxInScriptType::SPENDPUBKEY);
   EXPECT_EQ(BtcUtils::getTxInAddr(script, prevHash), a160);
   EXPECT_EQ(BtcUtils::getTxInAddr(script, prevHash, scrType), a160);
   EXPECT_EQ(BtcUtils::getTxInAddrFromType(script,  scrType), a160);
   //txInHash160s.push_back( READHEX("957efec6af757ccbbcf9a436f0083c5ddaa3bf1d")); // this one can't be determined
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(BtcUtilsTest, TxInScriptID_SpendMultisig)
{

   BinaryData script = READHEX(
      "004830450221009254113fa46918f299b1d18ec918613e56cffbeba0960db05f"
      "66b51496e5bf3802201e229de334bd753a2b08b36cc3f38f5263a23e9714a737"
      "520db45494ec095ce80148304502206ee62f539d5cd94f990b7abfda77750f58"
      "ff91043c3f002501e5448ef6dba2520221009d29229cdfedda1dd02a1a90bb71"
      "b30b77e9c3fc28d1353f054c86371f6c2a8101");
   BinaryData a160 =  BtcUtils::BadAddress;
   BinaryData prevHash = prevHashReg_;
   auto scrType = BtcUtils::getTxInScriptType(script, prevHash);
   EXPECT_EQ(scrType, TxInScriptType::SPENDMULTI);
   EXPECT_EQ(BtcUtils::getTxInAddr(script, prevHash), a160);
   EXPECT_EQ(BtcUtils::getTxInAddr(script, prevHash, scrType), a160);
   EXPECT_EQ(BtcUtils::getTxInAddrFromType(script,  scrType), a160);


   vector<BinaryDataRef> scrParts = BtcUtils::splitPushOnlyScriptRefs(script);
   BinaryData zero = READHEX("00");
   BinaryData sig1 = READHEX(
      "30450221009254113fa46918f299b1d18ec918613e56cffbeba0960db05f66b5"
      "1496e5bf3802201e229de334bd753a2b08b36cc3f38f5263a23e9714a737520d"
      "b45494ec095ce801");
   BinaryData sig2 = READHEX(
      "304502206ee62f539d5cd94f990b7abfda77750f58ff91043c3f002501e5448e"
      "f6dba2520221009d29229cdfedda1dd02a1a90bb71b30b77e9c3fc28d1353f05"
      "4c86371f6c2a8101");

   EXPECT_EQ(scrParts.size(), 3ULL);
   EXPECT_EQ(scrParts[0], zero);
   EXPECT_EQ(scrParts[1], sig1);
   EXPECT_EQ(scrParts[2], sig2);

   //BinaryData p2sh = READHEX("5221034758cefcb75e16e4dfafb32383b709fa632086ea5ca982712de6add93060b17a2103fe96237629128a0ae8c3825af8a4be8fe3109b16f62af19cec0b1eb93b8717e252ae");
   //BinaryData pub1 = READHEX("034758cefcb75e16e4dfafb32383b709fa632086ea5ca982712de6add93060b17a");
   //BinaryData pub1 = READHEX("03fe96237629128a0ae8c3825af8a4be8fe3109b16f62af19cec0b1eb93b8717e2");
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(BtcUtilsTest, TxInScriptID_SpendP2SH)
{
   // Spending P2SH output as above:  fd16d6bbf1a3498ca9777b9d31ceae883eb8cb6ede1fafbdd218bae107de66fe (TxIn: 1, 219 B)
   // Leading 0x00 byte is required due to a bug in OP_CHECKMULTISIG
   BinaryData script = READHEX(
      "004830450221009254113fa46918f299b1d18ec918613e56cffbeba0960db05f"
      "66b51496e5bf3802201e229de334bd753a2b08b36cc3f38f5263a23e9714a737"
      "520db45494ec095ce80148304502206ee62f539d5cd94f990b7abfda77750f58"
      "ff91043c3f002501e5448ef6dba2520221009d29229cdfedda1dd02a1a90bb71"
      "b30b77e9c3fc28d1353f054c86371f6c2a8101475221034758cefcb75e16e4df"
      "afb32383b709fa632086ea5ca982712de6add93060b17a2103fe96237629128a"
      "0ae8c3825af8a4be8fe3109b16f62af19cec0b1eb93b8717e252ae");
   BinaryData a160 =  READHEX("d0c15a7d41500976056b3345f542d8c944077c8a");
   BinaryData prevHash = prevHashReg_;
   auto scrType = BtcUtils::getTxInScriptType(script, prevHash);
   EXPECT_EQ(scrType, TxInScriptType::SPENDP2SH);
   EXPECT_EQ(BtcUtils::getTxInAddr(script, prevHash), a160);
   EXPECT_EQ(BtcUtils::getTxInAddr(script, prevHash, scrType), a160);
   EXPECT_EQ(BtcUtils::getTxInAddrFromType(script,  scrType), a160);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(BtcUtilsTest, TxInScriptID_ShortScript)
{
   //getTxInScriptType read script[1] to script[4] whatever the size
   for (uint8_t opcode : {0x00, 0x51, 0x76}) {
      BinaryData script;
      script.append(opcode);
      EXPECT_EQ(BtcUtils::getTxInScriptType(script, prevHashReg_),
         TxInScriptType::NONSTANDARD);
   }
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(BtcUtilsTest, TxCalcLength_ScriptLengthWrap)
{
   //txin script length 2^64-28: 36 + 9 + len + 4 wrapped around to 21
   auto txin = READHEX(
      "1111111111111111111111111111111111111111111111111111111111111111"
      "00000000" "ffe4ffffffffffffff" "ffffffff");
   EXPECT_THROW(BtcUtils::TxInCalcLength(txin.getPtr(), txin.getSize()),
      BtcUtils::BlockDeserializingException);

   //txout script length 2^64-16: 8 + 9 + len wrapped around to 1
   auto txout = READHEX("e803000000000000" "fff0ffffffffffffff" "51");
   EXPECT_THROW(BtcUtils::TxOutCalcLength(txout.getPtr(), txout.getSize()),
      BtcUtils::BlockDeserializingException);

   //a tx from the fuzzer with such a txin, TxCalcLength took it for a
   //21 byte txin
   auto rawTx = READHEX(
      "0000503001000000cb2b2e7e8649e49c9d9c45c5a1ffff900d0000300100"
      "0000ffe4ffffffffffffffffe4ffffffffffffff");
   vector<size_t> offsetsIn, offsetsOut, offsetsWit;
   EXPECT_THROW(BtcUtils::TxCalcLength(rawTx.getPtr(), rawTx.getSize(),
      &offsetsIn, &offsetsOut, &offsetsWit),
      BtcUtils::BlockDeserializingException);

   //same tx as the unsigned tx of a PSBT
   BinaryWriter psbt;
   psbt.put_BinaryData(READHEX("70736274ff0100"));
   psbt.put_var_int(rawTx.getSize());
   psbt.put_BinaryData(rawTx);
   psbt.put_uint8_t(0);
   EXPECT_ANY_THROW(Signing::Signer::fromPSBT(psbt.getData().getRef()));
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(BtcUtilsTest, TxCalcLength_WitnessLengthWrap)
{
   /*
   2^64-1 stack items, a 0 byte item, then an item of 2^64-10 bytes: adding
   that length and its 9 byte varint brought the witness length back to
   where the 0 byte item started, and the loop never ended
   */
   auto witness = READHEX("ffffffffffffffffff" "00" "fff6ffffffffffffff");
   EXPECT_THROW(
      BtcUtils::TxWitnessCalcLength(witness.getPtr(), witness.getSize()),
      BtcUtils::BlockDeserializingException);

   //a stack item count larger than what's left
   auto witnessCount = READHEX("fd0001" "00" "00");
   EXPECT_THROW(BtcUtils::TxWitnessCalcLength(
      witnessCount.getPtr(), witnessCount.getSize()),
      BtcUtils::BlockDeserializingException);

   //in a segwit tx
   auto rawTx = READHEX("02000000" "0001" "01"
      "1111111111111111111111111111111111111111111111111111111111111111"
      "00000000" "00" "ffffffff" "00"
      "ffffffffffffffffff" "00" "fff6ffffffffffffff" "00000000");
   vector<size_t> offsetsIn, offsetsOut, offsetsWit;
   EXPECT_THROW(BtcUtils::TxCalcLength(rawTx.getPtr(), rawTx.getSize(),
      &offsetsIn, &offsetsOut, &offsetsWit),
      BtcUtils::BlockDeserializingException);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(BtcUtilsTest, StoredTxCalcLength_FraggedTxOutCount)
{
   //the txouts of a fragged stored tx aren't in the buffer, their count
   //sized a vector unchecked
   auto raw = READHEX("0200000001"
      "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
      "0000000000ffffffff" "ff0010080068686868" "00000000");
   vector<size_t> offsetsIn, offsetsOut, offsetsWit;
   EXPECT_THROW(BtcUtils::StoredTxCalcLength(raw.getPtr(), raw.getSize(),
      true, &offsetsIn, &offsetsOut, &offsetsWit),
      BtcUtils::BlockDeserializingException);

   //the largest count a txout id allows is fine
   auto rawMax = READHEX("0200000001"
      "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
      "0000000000ffffffff" "fdffff" "00000000");
   EXPECT_NO_THROW(BtcUtils::StoredTxCalcLength(
      rawMax.getPtr(), rawMax.getSize(),
      true, &offsetsIn, &offsetsOut, &offsetsWit));
   EXPECT_EQ(offsetsOut.size(), 0x10000U);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(BtcUtilsTest, BitsToDifficulty)
{
   double a = BtcUtils::convertDiffBitsToDouble(READHEX("ffff001d"));
   double b = BtcUtils::convertDiffBitsToDouble(READHEX("be2f021a"));
   double c = BtcUtils::convertDiffBitsToDouble(READHEX("3daa011a"));

   EXPECT_DOUBLE_EQ(a, 1.0);
   EXPECT_DOUBLE_EQ(b, 7672999.920164138);
   EXPECT_DOUBLE_EQ(c, 10076292.883418716);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(BtcUtilsTest, ScriptToOpCodes)
{
   BinaryData complexScript = READHEX(
      "526b006b7dac7ca9143cd1def404e12a85ead2b4d3f5f9f817fb0d46ef879a6c"
      "936b7dac7ca9146a4e7d5f798e90e84db9244d4805459f87275943879a6c936b"
      "7dac7ca914486efdd300987a054510b4ce1148d4ad290d911e879a6c936b6c6ca2");

   vector<string> opstr;
   opstr.reserve(40);
   opstr.push_back(string("OP_2"));
   opstr.push_back(string("OP_TOALTSTACK"));
   opstr.push_back(string("OP_0"));
   opstr.push_back(string("OP_TOALTSTACK"));
   opstr.push_back(string("OP_TUCK"));
   opstr.push_back(string("OP_CHECKSIG"));
   opstr.push_back(string("OP_SWAP"));
   opstr.push_back(string("OP_HASH160"));
   opstr.push_back(string("[PUSHDATA -- 20 BYTES:]"));
   opstr.push_back(string("3cd1def404e12a85ead2b4d3f5f9f817fb0d46ef"));
   opstr.push_back(string("OP_EQUAL"));
   opstr.push_back(string("OP_BOOLAND"));
   opstr.push_back(string("OP_FROMALTSTACK"));
   opstr.push_back(string("OP_ADD"));
   opstr.push_back(string("OP_TOALTSTACK"));
   opstr.push_back(string("OP_TUCK"));
   opstr.push_back(string("OP_CHECKSIG"));
   opstr.push_back(string("OP_SWAP"));
   opstr.push_back(string("OP_HASH160"));
   opstr.push_back(string("[PUSHDATA -- 20 BYTES:]"));
   opstr.push_back(string("6a4e7d5f798e90e84db9244d4805459f87275943"));
   opstr.push_back(string("OP_EQUAL"));
   opstr.push_back(string("OP_BOOLAND"));
   opstr.push_back(string("OP_FROMALTSTACK"));
   opstr.push_back(string("OP_ADD"));
   opstr.push_back(string("OP_TOALTSTACK"));
   opstr.push_back(string("OP_TUCK"));
   opstr.push_back(string("OP_CHECKSIG"));
   opstr.push_back(string("OP_SWAP"));
   opstr.push_back(string("OP_HASH160"));
   opstr.push_back(string("[PUSHDATA -- 20 BYTES:]"));
   opstr.push_back(string("486efdd300987a054510b4ce1148d4ad290d911e"));
   opstr.push_back(string("OP_EQUAL"));
   opstr.push_back(string("OP_BOOLAND"));
   opstr.push_back(string("OP_FROMALTSTACK"));
   opstr.push_back(string("OP_ADD"));
   opstr.push_back(string("OP_TOALTSTACK"));
   opstr.push_back(string("OP_FROMALTSTACK"));
   opstr.push_back(string("OP_FROMALTSTACK"));
   opstr.push_back(string("OP_GREATERTHANOREQUAL"));

   auto output = Armory::convertScriptToOpStrings(complexScript);
   ASSERT_EQ(output.size(), opstr.size());
   for(uint32_t i=0; i<opstr.size(); i++)
      EXPECT_EQ(output[i], opstr[i]);
}

TEST_F(BtcUtilsTest, RpcAuthString)
{
   std::string pass{"Ksahl_4ahyDnoaD83Um2Lcdst3QHN6O_04awLyatMkI"};
   std::string salt{"7dcceaa76f9c1e1795cc8cbc83153f40"};
   std::string saltedPass{"c1b469f5f1deeb0b0c4755a70a8c81f621058c6af32ee7380d0fb65a98e4b795"};

   auto hmac = BtcUtils::getSaltedRpcPass(salt, pass);
   EXPECT_EQ(hmac.toHexStr(), saltedPass);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(BtcUtilsTest, TxIn_ScriptPastCopy)
{
   //a 21 byte txin, what TxInCalcLength made of a script length of
   //2^64-28: unserialize_checked read the script length past the copy
   auto rawTx = READHEX(
      "0000503001000000cb2b2e7e8649e49c9d9c45c5a1ffff900d0000300100"
      "0000ffe4ffffffffffffffffe4ffffffffffffff");
   EXPECT_THROW({ TxIn txin(rawTx.getSliceRef(5, 21), 21); },
      BtcUtils::BlockDeserializingException);

   //44 bytes: outpoint, a script length of 0xffff, a 1 byte script and the
   //sequence: the script length was used without checking it against the copy
   auto shortTxIn = READHEX(
      "1111111111111111111111111111111111111111111111111111111111111111"
      "00000000" "fdffff" "51" "ffffffff");
   EXPECT_THROW({ TxIn txin(shortTxIn.getRef(), shortTxIn.getSize()); },
      BtcUtils::BlockDeserializingException);

   //the same txin with its 1 byte script fits
   auto goodTxIn = READHEX(
      "1111111111111111111111111111111111111111111111111111111111111111"
      "00000000" "01" "51" "ffffffff");
   TxIn txin(goodTxIn.getRef(), goodTxIn.getSize());
   EXPECT_EQ(txin.getScript(), READHEX("51"));
   EXPECT_EQ(txin.getSequence(), UINT32_MAX);

   //that tx as the unsigned tx of a PSBT: Signer::fromPSBT makes a TxIn
   //copy of each txin
   BinaryWriter psbt;
   psbt.put_BinaryData(READHEX("70736274ff0100"));
   psbt.put_var_int(rawTx.getSize());
   psbt.put_BinaryData(rawTx);
   psbt.put_uint8_t(0);
   EXPECT_ANY_THROW(Signing::Signer::fromPSBT(psbt.getData().getRef()));
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(BtcUtilsTest, Tx_IsCoinbase_NoInputs)
{
   //isCoinbase read the outpoint hash of txin 0 of a tx without txins
   auto rawTx = READHEX("02000000" "00" "00" "00000000");
   Tx tx(rawTx.getPtr(), rawTx.getSize());
   EXPECT_EQ(tx.getNumTxIn(), 0U);
   EXPECT_FALSE(tx.isCoinbase());
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(BtcUtilsTest, BCTX_SegWitNoTxOut)
{
   //getHash found the witness data after txouts_.back()
   auto rawTx = READHEX("02000000" "0001" "01"
      "1111111111111111111111111111111111111111111111111111111111111111"
      "00000000" "00" "ffffffff" "00" "0101aa" "00000000");
   auto noWitness = READHEX("02000000" "01"
      "1111111111111111111111111111111111111111111111111111111111111111"
      "00000000" "00" "ffffffff" "00" "00000000");
   auto bctx = BCTX::parse(rawTx.getPtr(), rawTx.getSize());
   ASSERT_NE(bctx, nullptr);
   EXPECT_EQ(bctx->getHash(), BtcUtils::getHash256(noWitness));

   //and with a txout, the hash is still that of the tx without witness
   auto rawTx2 = READHEX("02000000" "0001" "01"
      "1111111111111111111111111111111111111111111111111111111111111111"
      "00000000" "00" "ffffffff" "01" "e803000000000000" "0151"
      "0101aa" "00000000");
   auto noWitness2 = READHEX("02000000" "01"
      "1111111111111111111111111111111111111111111111111111111111111111"
      "00000000" "00" "ffffffff" "01" "e803000000000000" "0151"
      "00000000");
   auto bctx2 = BCTX::parse(rawTx2.getPtr(), rawTx2.getSize());
   ASSERT_NE(bctx2, nullptr);
   EXPECT_EQ(bctx2->getHash(), BtcUtils::getHash256(noWitness2));
   Tx tx2(rawTx2.getPtr(), rawTx2.getSize());
   EXPECT_EQ(bctx2->getHash(), tx2.getThisHash());
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(BtcUtilsTest, TxOutScriptRef_EmptyScrAddr)
{
   //fromScrAddr read the prefix of an empty scrAddr
   EXPECT_ANY_THROW(TxOutScriptRef::fromScrAddr(BinaryDataRef{}));
}

////////////////////////////////////////////////////////////////////////////////
////////////////////////////////////////////////////////////////////////////////
class BlockObjTest : public ::testing::Test
{
protected:
   void SetUp() override
   {
      homedir_ = std::filesystem::path("./fakehomedir");
      FileUtils::removeDirectory(homedir_);
      std::filesystem::create_directory(homedir_);

      Config::reset();
      Config::DBSettings::setServiceType(SERVICE_UNITTEST);
      Config::parseArgs({
         "--datadir=./fakehomedir",
         "--offline",
         "--db-type=DB_BARE",
         "--disable-zc"},
         Config::ProcessType::DB);

      rawHead_ = READHEX(
         "01000000"
         "1d8f4ec0443e1f19f305e488c1085c95de7cc3fd25e0d2c5bb5d000000000000"
         "9762547903d36881a86751f3f5049e23050113f779735ef82734ebf0b4450081"
         "d8c8c84d"
         "b3936a1a"
         "334b035b");
      bh_ = std::make_unique<Armory::BlockHeader>(rawHead_);

      headHashLE_ = READHEX(
         "1195e67a7a6d0674bbd28ae096d602e1f038c8254b49dfe79d47000000000000");
      headHashBE_ = READHEX(
         "000000000000479de7df494b25c838f0e102d696e08ad2bb74066d7a7ae69511");

      rawTx0_ = READHEX(
         "01000000016290dce984203b6a5032e543e9e272d8bce934c7de4d15fa0fe44d"
         "d49ae4ece9010000008b48304502204f2fa458d439f957308bca264689aa175e"
         "3b7c5f78a901cb450ebd20936b2c500221008ea3883a5b80128e55c9c6070aa6"
         "264e1e0ce3d18b7cd7e85108ce3d18b7419a0141044202550a5a6d3bb81549c4"
         "a7803b1ad59cdbba4770439a4923624a8acfc7d34900beb54a24188f7f0a4068"
         "9d905d4847cc7d6c8d808a457d833c2d44ef83f76bffffffff0242582c0a0000"
         "00001976a914c1b4695d53b6ee57a28647ce63e45665df6762c288ac80d1f008"
         "000000001976a9140e0aec36fe2545fb31a41164fb6954adcd96b34288ac0000"
         "0000");

      rawTx1_ = READHEX(
         "0100000001f658dbc28e703d86ee17c9a2d3b167a8508b082fa0745f55be5144"
         "a4369873aa010000008c49304602210041e1186ca9a41fdfe1569d5d807ca7ff"
         "6c5ffd19d2ad1be42f7f2a20cdc8f1cc0221003366b5d64fe81e53910e156914"
         "091d12646bc0d1d662b7a65ead3ebe4ab8f6c40141048d103d81ac9691cf13f3"
         "fc94e44968ef67b27f58b27372c13108552d24a6ee04785838f34624b294afee"
         "83749b64478bb8480c20b242c376e77eea2b3dc48b4bffffffff0200e1f50500"
         "0000001976a9141b00a2f6899335366f04b277e19d777559c35bc888ac40aeeb"
         "02000000001976a9140e0aec36fe2545fb31a41164fb6954adcd96b34288ac00"
         "000000");

      rawBlock_ = READHEX(
         // Header (80 bytes in 6 fields)
         "01000000"
         "eb10c9a996a2340a4d74eaab41421ed8664aa49d18538bab5901000000000000"
         "5a2f06efa9f2bd804f17877537f2080030cadbfa1eb50e02338117cc604d91b9"
         "b7541a4e"
         "cfbb0a1a"
         "64f1ade7"
         // NumTx (3)
         "03"
         // Tx0 (Coinbase)
         "0100000001000000000000000000000000000000000000000000000000000000"
         "0000000000ffffffff0804cfbb0a1a02360affffffff0100f2052a0100000043"
         "4104c2239c4eedb3beb26785753463be3ec62b82f6acd62efb65f452f8806f2e"
         "de0b338e31d1f69b1ce449558d7061aa1648ddc2bf680834d3986624006a272d"
         "c21cac00000000"
         // Tx1 (Regular)
         "0100000003e8caa12bcb2e7e86499c9de49c45c5a1c6167ea4"
         "b894c8c83aebba1b6100f343010000008c493046022100e2f5af5329d1244807"
         "f8347a2c8d9acc55a21a5db769e9274e7e7ba0bb605b26022100c34ca3350df5"
         "089f3415d8af82364d7f567a6a297fcc2c1d2034865633238b8c014104129e42"
         "2ac490ddfcb7b1c405ab9fb42441246c4bca578de4f27b230de08408c64cad03"
         "af71ee8a3140b40408a7058a1984a9f246492386113764c1ac132990d1ffffff"
         "ff5b55c18864e16c08ef9989d31c7a343e34c27c30cd7caa759651b0e08cae01"
         "06000000008c4930460221009ec9aa3e0caf7caa321723dea561e232603e0068"
         "6d4bfadf46c5c7352b07eb00022100a4f18d937d1e2354b2e69e02b18d11620a"
         "6a9332d563e9e2bbcb01cee559680a014104411b35dd963028300e36e82ee8cf"
         "1b0c8d5bf1fc4273e970469f5cb931ee07759a2de5fef638961726d04bd5eb4e"
         "5072330b9b371e479733c942964bb86e2b22ffffffff3de0c1e913e6271769d8"
         "c0172cea2f00d6d3240afc3a20f9fa247ce58af30d2a010000008c4930460221"
         "00b610e169fd15ac9f60fe2b507529281cf2267673f4690ba428cbb2ba3c3811"
         "fd022100ffbe9e3d71b21977a8e97fde4c3ba47b896d08bc09ecb9d086bb5917"
         "5b5b9f03014104ff07a1833fd8098b25f48c66dcf8fde34cbdbcc0f5f21a8c20"
         "05b160406cbf34cc432842c6b37b2590d16b165b36a3efc9908d65fb0e605314"
         "c9b278f40f3e1affffffff0240420f00000000001976a914adfa66f57ded1b65"
         "5eb4ccd96ee07ca62bc1ddfd88ac007d6a7d040000001976a914981a0c9ae61f"
         "a8f8c96ae6f8e383d6e07e77133e88ac00000000"
         // Tx2 (Regular)
         "010000000138e7586e078428"
         "0df58bd3dc5e3d350c9036b1ec4107951378f45881799c92a4000000008a4730"
         "4402207c945ae0bbdaf9dadba07bdf23faa676485a53817af975ddf85a104f76"
         "4fb93b02201ac6af32ddf597e610b4002e41f2de46664587a379a0161323a853"
         "89b4f82dda014104ec8883d3e4f7a39d75c9f5bb9fd581dc9fb1b7cdf7d6b5a6"
         "65e4db1fdb09281a74ab138a2dba25248b5be38bf80249601ae688c90c6e0ac8"
         "811cdb740fcec31dffffffff022f66ac61050000001976a914964642290c194e"
         "3bfab661c1085e47d67786d2d388ac2f77e200000000001976a9141486a7046a"
         "ffd935919a3cb4b50a8a0c233c286c"
         "88ac00000000");

      rawTxIn_ = READHEX(
         // Outpoint
         "0044fbc929d78e4203eed6f1d3d39c0157d8e5c100bbe0886779c0ebf6a69324"
         "01000000"
         // Script Size
         "8a"
         // SigScript
         "47304402206568144ed5e7064d6176c74738b04c08ca19ca54ddeb480084b77f"
         "45eebfe57802207927d6975a5ac0e1bb36f5c05356dcda1f521770511ee5e032"
         "39c8e1eecf3aed0141045d74feae58c4c36d7c35beac05eddddc78b3ce4b0249"
         "1a2eea72043978056a8bc439b99ddaad327207b09ef16a8910828e805b0cc8c1"
         "1fba5caea2ee939346d7"
         // Sequence
         "ffffffff");

      rawTxOut_ = READHEX(
         // Value
         "ac4c8bd500000000"
         // Script size (var_int)
         "19"
         // Script
         "76""a9""14""8dce8946f1c7763bb60ea5cf16ef514cbed0633b""88""ac");
   }

   void TearDown() override
   {
      FileUtils::removeDirectory(homedir_);
      Armory::Config::reset();
   }

   BinaryData rawHead_;
   BinaryData headHashLE_;
   BinaryData headHashBE_;

   BinaryData rawBlock_;

   BinaryData rawTx0_;
   BinaryData rawTx1_;
   BinaryData rawTxIn_;
   BinaryData rawTxOut_;

   std::unique_ptr<Armory::BlockHeader> bh_;
   std::filesystem::path homedir_;
};

////////////////////////////////////////////////////////////////////////////////
TEST_F(BlockObjTest, HeaderProperties)
{
   BinaryData prevHash = READHEX(
      "1d8f4ec0443e1f19f305e488c1085c95de7cc3fd25e0d2c5bb5d000000000000");
   BinaryData merkleRoot = READHEX(
      "9762547903d36881a86751f3f5049e23050113f779735ef82734ebf0b4450081");

   // The values are actually little-endian in the serialization, but
   // 0x____ notation requires big-endian
   uint32_t   timestamp =        0x4dc8c8d8;
   BinaryData diffBits  = READHEX("b3936a1a");

   EXPECT_EQ(bh_->getPrevHash().getRef(), prevHash);
   EXPECT_EQ(bh_->getTimestamp(), timestamp);
   EXPECT_DOUBLE_EQ(bh_->getDifficulty(), 157416.40184364893);

   BinaryDataRef bdrThis(headHashLE_);
   BinaryDataRef bdrPrev(rawHead_.getPtr()+4, 32);
   EXPECT_EQ(bh_->getThisHash().getRef(), bdrThis);
   EXPECT_EQ(bh_->getPrevHash().getRef(), bdrPrev);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(BlockObjTest, OutPointProperties)
{
   BinaryData rawOP = READHEX(
      "0044fbc929d78e4203eed6f1d3d39c0157d8e5c100bbe0886779c0ebf6a69324"
      "01000000");
   BinaryData prevHash = READHEX(
      "0044fbc929d78e4203eed6f1d3d39c0157d8e5c100bbe0886779c0ebf6a69324");
   BinaryData prevIdx = READHEX(
      "01000000");

   Outpoint op1{prevHash, 12};
   Outpoint op2{rawOP.getPtr(), rawOP.getSize()};

   EXPECT_EQ(op1.getTxHash().getSize(), 32);
   EXPECT_EQ(op1.getTxOutIndex(), 12);
   EXPECT_EQ(op1.getTxHash(), prevHash);
   EXPECT_EQ(op1.getTxHashRef(), prevHash.getRef());

   EXPECT_EQ(op2.getTxHash().getSize(), 32);
   EXPECT_EQ(op2.getTxOutIndex(), 1);
   EXPECT_EQ(op2.getTxHash(), prevHash);
   EXPECT_EQ(op2.getTxHashRef(), prevHash.getRef());
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(BlockObjTest, OutPointSerialize)
{
   BinaryData rawOP = READHEX(
      "0044fbc929d78e4203eed6f1d3d39c0157d8e5c100bbe0886779c0ebf6a69324"
      "01000000");
   BinaryData prevHash = READHEX(
      "0044fbc929d78e4203eed6f1d3d39c0157d8e5c100bbe0886779c0ebf6a69324");
   BinaryData prevIdx = READHEX(
      "01000000");

   Outpoint op(rawOP.getPtr(), rawOP.getSize());
   EXPECT_EQ(op.getTxHash().getSize(), 32ULL);
   EXPECT_EQ(op.getTxOutIndex(), 1ULL);
   EXPECT_EQ(op.getTxHash(), prevHash);
   EXPECT_EQ(op.getTxHashRef(), prevHash.getRef());

   EXPECT_EQ(op.serialize(), rawOP);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(BlockObjTest, TxUnserialize)
{
   uint32_t len = rawTx0_.getSize();
   BinaryData tx0hash = READHEX(
      "aa739836a44451be555f74a02f088b50a867b1d3a2c917ee863d708ec2db58f6");

   BinaryData tx0_In0  = READHEX("aff189b24a36a1b93de2ea4d157c13d18251270a");
   BinaryData tx0_Out0 = READHEX("c1b4695d53b6ee57a28647ce63e45665df6762c2");
   BinaryData tx0_Out1 = READHEX("0e0aec36fe2545fb31a41164fb6954adcd96b342");
   BinaryData tx0_Val0 = READHEX("42582c0a00000000");
   BinaryData tx0_Val1 = READHEX("80d1f00800000000");
   BinaryRefReader brr(rawTx0_);

   uint64_t v0 = *(uint64_t*)tx0_Val0.getPtr();
   uint64_t v1 = *(uint64_t*)tx0_Val1.getPtr();

   std::vector<Tx> txs {
      Tx{rawTx0_.getPtr(), len},
      Tx{brr},
      Tx{rawTx0_},
      Tx{rawTx0_.getRef()},
      Tx::createFromStr(rawTx0_)
   };

   txs.emplace_back(Tx{rawTx0_.getPtr(), len});
   txs.emplace_back(Tx{rawTx0_});
   txs.emplace_back(Tx{rawTx0_.getRef()});

   brr.resetPosition();
   txs.emplace_back(Tx{brr});

   for (const auto& tx : txs) {
      EXPECT_NE(   tx.getSize(), 0);
      EXPECT_EQ(   tx.getSize(), len);

      EXPECT_EQ(   tx.getVersion(), 1ULL);
      EXPECT_EQ(   tx.getNumTxIn(), 1ULL);
      EXPECT_EQ(   tx.getNumTxOut(), 2ULL);
      EXPECT_EQ(   tx.getThisHash(), tx0hash.copySwapEndian());

      EXPECT_EQ(   tx.getTxInOffset(0),    5ULL);
      EXPECT_EQ(   tx.getTxInOffset(1),  185ULL);
      EXPECT_EQ(   tx.getTxOutOffset(0), 186ULL);
      EXPECT_EQ(   tx.getTxOutOffset(1), 220ULL);
      EXPECT_EQ(   tx.getTxOutOffset(2), 254ULL);

      EXPECT_EQ(   tx.getLockTime(), 0ULL);

      EXPECT_EQ(   tx.serialize(), rawTx0_);
      EXPECT_EQ(   tx.getTxInCopy(0).getSenderScrAddrIfAvail(), tx0_In0);
      EXPECT_EQ(   tx.getTxOutCopy(0).getScrAddress(), HASH160PREFIX+tx0_Out0);
      EXPECT_EQ(   tx.getTxOutCopy(1).getScrAddress(), HASH160PREFIX+tx0_Out1);
      EXPECT_EQ(   tx.getTxOutCopy(0).getAmount(), v0);
      EXPECT_EQ(   tx.getTxOutCopy(1).getAmount(), v1);
      EXPECT_EQ(   tx.getSumOfOutputs(),  v0+v1);
   }
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(BlockObjTest, TxCalcLength_TooShort)
{
   //a valid tx still parses to its full length
   std::vector<size_t> offIn, offOut, offWit;
   EXPECT_EQ(BtcUtils::TxCalcLength(rawTx0_.getPtr(), rawTx0_.getSize(),
      &offIn, &offOut, &offWit), rawTx0_.getSize());
   EXPECT_EQ(BtcUtils::StoredTxCalcLength(rawTx0_.getPtr(), rawTx0_.getSize(),
      false, &offIn, &offOut, &offWit), rawTx0_.getSize());

   //4 and 5 byte txs. The 2 bytes past the version are a segwit marker, so a
   //read past the size handed to the parser would show up as a different error
   auto data = READHEX("01000000" "0001");
   for (size_t len : {4, 5}) {
      std::vector<size_t> in, out, wit;
      EXPECT_THROW(BtcUtils::TxCalcLength(data.getPtr(), len,
         &in, &out, &wit), BtcUtils::BlockDeserializingException);
      EXPECT_THROW(BtcUtils::StoredTxCalcLength(data.getPtr(), len,
         false, &in, &out, &wit), BtcUtils::BlockDeserializingException);
   }
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(BlockObjTest, TxCalcLength_TxInCountTooLarge)
{
   //txin count of 2^32, then 2^64-1, with no txin data behind it
   for (auto hex : {"01000000" "ff0000000001000000",
      "01000000" "ffffffffffffffffff"}) {
      auto data = READHEX(hex);
      std::vector<size_t> in, out, wit;
      EXPECT_THROW(BtcUtils::TxCalcLength(data.getPtr(), data.getSize(),
         &in, &out, &wit), BtcUtils::BlockDeserializingException);
      EXPECT_THROW(BtcUtils::StoredTxCalcLength(data.getPtr(), data.getSize(),
         false, &in, &out, &wit), BtcUtils::BlockDeserializingException);
   }
}

////////////////////////////////////////////////////////////////////////////////
////////////////////////////////////////////////////////////////////////////////
class StoredBlockObjTest : public ::testing::Test
{
protected:
   void SetUp() override
   {
      rawHead_ = READHEX(
         "01000000"
         "1d8f4ec0443e1f19f305e488c1085c95de7cc3fd25e0d2c5bb5d000000000000"
         "9762547903d36881a86751f3f5049e23050113f779735ef82734ebf0b4450081"
         "d8c8c84d"
         "b3936a1a"
         "334b035b");
      headHashLE_ = READHEX(
         "1195e67a7a6d0674bbd28ae096d602e1f038c8254b49dfe79d47000000000000");
      headHashBE_ = READHEX(
         "000000000000479de7df494b25c838f0e102d696e08ad2bb74066d7a7ae69511");

      rawTx0_ = READHEX( 
         "01000000016290dce984203b6a5032e543e9e272d8bce934c7de4d15fa0fe44d"
         "d49ae4ece9010000008b48304502204f2fa458d439f957308bca264689aa175e"
         "3b7c5f78a901cb450ebd20936b2c500221008ea3883a5b80128e55c9c6070aa6"
         "264e1e0ce3d18b7cd7e85108ce3d18b7419a0141044202550a5a6d3bb81549c4"
         "a7803b1ad59cdbba4770439a4923624a8acfc7d34900beb54a24188f7f0a4068"
         "9d905d4847cc7d6c8d808a457d833c2d44ef83f76bffffffff0242582c0a0000"
         "00001976a914c1b4695d53b6ee57a28647ce63e45665df6762c288ac80d1f008"
         "000000001976a9140e0aec36fe2545fb31a41164fb6954adcd96b34288ac0000"
         "0000");
      rawTx1_ = READHEX( 
         "0100000001f658dbc28e703d86ee17c9a2d3b167a8508b082fa0745f55be5144"
         "a4369873aa010000008c49304602210041e1186ca9a41fdfe1569d5d807ca7ff"
         "6c5ffd19d2ad1be42f7f2a20cdc8f1cc0221003366b5d64fe81e53910e156914"
         "091d12646bc0d1d662b7a65ead3ebe4ab8f6c40141048d103d81ac9691cf13f3"
         "fc94e44968ef67b27f58b27372c13108552d24a6ee04785838f34624b294afee"
         "83749b64478bb8480c20b242c376e77eea2b3dc48b4bffffffff0200e1f50500"
         "0000001976a9141b00a2f6899335366f04b277e19d777559c35bc888ac40aeeb"
         "02000000001976a9140e0aec36fe2545fb31a41164fb6954adcd96b34288ac00"
         "000000");

      rawBlock_ = READHEX(
         "01000000eb10c9a996a2340a4d74eaab41421ed8664aa49d18538bab59010000"
         "000000005a2f06efa9f2bd804f17877537f2080030cadbfa1eb50e02338117cc"
         "604d91b9b7541a4ecfbb0a1a64f1ade703010000000100000000000000000000"
         "00000000000000000000000000000000000000000000ffffffff0804cfbb0a1a"
         "02360affffffff0100f2052a01000000434104c2239c4eedb3beb26785753463"
         "be3ec62b82f6acd62efb65f452f8806f2ede0b338e31d1f69b1ce449558d7061"
         "aa1648ddc2bf680834d3986624006a272dc21cac000000000100000003e8caa1"
         "2bcb2e7e86499c9de49c45c5a1c6167ea4b894c8c83aebba1b6100f343010000"
         "008c493046022100e2f5af5329d1244807f8347a2c8d9acc55a21a5db769e927"
         "4e7e7ba0bb605b26022100c34ca3350df5089f3415d8af82364d7f567a6a297f"
         "cc2c1d2034865633238b8c014104129e422ac490ddfcb7b1c405ab9fb4244124"
         "6c4bca578de4f27b230de08408c64cad03af71ee8a3140b40408a7058a1984a9"
         "f246492386113764c1ac132990d1ffffffff5b55c18864e16c08ef9989d31c7a"
         "343e34c27c30cd7caa759651b0e08cae0106000000008c4930460221009ec9aa"
         "3e0caf7caa321723dea561e232603e00686d4bfadf46c5c7352b07eb00022100"
         "a4f18d937d1e2354b2e69e02b18d11620a6a9332d563e9e2bbcb01cee559680a"
         "014104411b35dd963028300e36e82ee8cf1b0c8d5bf1fc4273e970469f5cb931"
         "ee07759a2de5fef638961726d04bd5eb4e5072330b9b371e479733c942964bb8"
         "6e2b22ffffffff3de0c1e913e6271769d8c0172cea2f00d6d3240afc3a20f9fa"
         "247ce58af30d2a010000008c493046022100b610e169fd15ac9f60fe2b507529"
         "281cf2267673f4690ba428cbb2ba3c3811fd022100ffbe9e3d71b21977a8e97f"
         "de4c3ba47b896d08bc09ecb9d086bb59175b5b9f03014104ff07a1833fd8098b"
         "25f48c66dcf8fde34cbdbcc0f5f21a8c2005b160406cbf34cc432842c6b37b25"
         "90d16b165b36a3efc9908d65fb0e605314c9b278f40f3e1affffffff0240420f"
         "00000000001976a914adfa66f57ded1b655eb4ccd96ee07ca62bc1ddfd88ac00"
         "7d6a7d040000001976a914981a0c9ae61fa8f8c96ae6f8e383d6e07e77133e88"
         "ac00000000010000000138e7586e0784280df58bd3dc5e3d350c9036b1ec4107"
         "951378f45881799c92a4000000008a47304402207c945ae0bbdaf9dadba07bdf"
         "23faa676485a53817af975ddf85a104f764fb93b02201ac6af32ddf597e610b4"
         "002e41f2de46664587a379a0161323a85389b4f82dda014104ec8883d3e4f7a3"
         "9d75c9f5bb9fd581dc9fb1b7cdf7d6b5a665e4db1fdb09281a74ab138a2dba25"
         "248b5be38bf80249601ae688c90c6e0ac8811cdb740fcec31dffffffff022f66"
         "ac61050000001976a914964642290c194e3bfab661c1085e47d67786d2d388ac"
         "2f77e200000000001976a9141486a7046affd935919a3cb4b50a8a0c233c286c"
         "88ac00000000");

      rawTxUnfrag_ = READHEX(
         // Version
         "01000000"
         // NumTxIn
         "02"
         // Start TxIn0
         "0044fbc929d78e4203eed6f1d3d39c0157d8e5c100bbe0886779c0"
         "ebf6a69324010000008a47304402206568144ed5e7064d6176c74738b04c08ca"
         "19ca54ddeb480084b77f45eebfe57802207927d6975a5ac0e1bb36f5c05356dc"
         "da1f521770511ee5e03239c8e1eecf3aed0141045d74feae58c4c36d7c35beac"
         "05eddddc78b3ce4b02491a2eea72043978056a8bc439b99ddaad327207b09ef1"
         "6a8910828e805b0cc8c11fba5caea2ee939346d7ffffffff"
         // Start TxIn1
         "45c866b219b17695"
         "2508f8e5aea728f950186554fc4a5807e2186a8e1c4009e5000000008c493046"
         "022100bd5d41662f98cfddc46e86ea7e4a3bc8fe9f1dfc5c4836eaf7df582596"
         "cfe0e9022100fc459ae4f59b8279d679003b88935896acd10021b6e2e4619377"
         "e336b5296c5e014104c00bab76a708ba7064b2315420a1c533ca9945eeff9754"
         "cdc574224589e9113469b4e71752146a10028079e04948ecdf70609bf1b9801f"
         "6b73ab75947ac339e5ffffffff"
         // NumTxOut
         "02"
         // Start TxOut0
         "ac4c8bd5000000001976a9148dce8946f1c7763bb60ea5cf16ef514cbed0633b88ac"
         // Start TxOut1
         "002f6859000000001976a9146a59ac0e8f553f292dfe5e9f3aaa1da93499c15e88ac"
         // Locktime
         "00000000");

      rawTxFragged_ = READHEX(
         //"01000000020044fbc929d78e4203eed6f1d3d39c0157d8e5c100bbe0886779c0"
         //"ebf6a69324010000008a47304402206568144ed5e7064d6176c74738b04c08ca"
         //"19ca54ddeb480084b77f45eebfe57802207927d6975a5ac0e1bb36f5c05356dc"
         //"da1f521770511ee5e03239c8e1eecf3aed0141045d74feae58c4c36d7c35beac"
         //"05eddddc78b3ce4b02491a2eea72043978056a8bc439b99ddaad327207b09ef1"
         //"6a8910828e805b0cc8c11fba5caea2ee939346d7ffffffff45c866b219b17695"
         //"2508f8e5aea728f950186554fc4a5807e2186a8e1c4009e5000000008c493046"
         //"022100bd5d41662f98cfddc46e86ea7e4a3bc8fe9f1dfc5c4836eaf7df582596"
         //"cfe0e9022100fc459ae4f59b8279d679003b88935896acd10021b6e2e4619377"
         //"e336b5296c5e014104c00bab76a708ba7064b2315420a1c533ca9945eeff9754"
         //"cdc574224589e9113469b4e71752146a10028079e04948ecdf70609bf1b9801f"
         //"6b73ab75947ac339e5ffffffff0200000000");
         // Version
         "01000000"
         // NumTxIn
         "02"
         // Start TxIn0
         "0044fbc929d78e4203eed6f1d3d39c0157d8e5c100bbe0886779c0"
         "ebf6a69324010000008a47304402206568144ed5e7064d6176c74738b04c08ca"
         "19ca54ddeb480084b77f45eebfe57802207927d6975a5ac0e1bb36f5c05356dc"
         "da1f521770511ee5e03239c8e1eecf3aed0141045d74feae58c4c36d7c35beac"
         "05eddddc78b3ce4b02491a2eea72043978056a8bc439b99ddaad327207b09ef1"
         "6a8910828e805b0cc8c11fba5caea2ee939346d7ffffffff"
         // Start TxIn1
         "45c866b219b17695"
         "2508f8e5aea728f950186554fc4a5807e2186a8e1c4009e5000000008c493046"
         "022100bd5d41662f98cfddc46e86ea7e4a3bc8fe9f1dfc5c4836eaf7df582596"
         "cfe0e9022100fc459ae4f59b8279d679003b88935896acd10021b6e2e4619377"
         "e336b5296c5e014104c00bab76a708ba7064b2315420a1c533ca9945eeff9754"
         "cdc574224589e9113469b4e71752146a10028079e04948ecdf70609bf1b9801f"
         "6b73ab75947ac339e5ffffffff"
         // NumTxOut
         "02"
         // ... TxOuts fragged out 
         // Locktime
         "00000000");

      rawTxOut0_ = READHEX(
         // Value
         "ac4c8bd500000000"
         // Script size (var_int)
         "19"
         // Script
         "76""a9""14""8dce8946f1c7763bb60ea5cf16ef514cbed0633b""88""ac");
      rawTxOut1_ = READHEX(
         // Value 
         "002f685900000000"
         // Script size (var_int)
         "19"
         // Script
         "76""a9""14""6a59ac0e8f553f292dfe5e9f3aaa1da93499c15e""88""ac");

      sbh_.setHeaderData(rawHead_);
   }

   BinaryData PREFBYTE(DbPrefix pref)
   {
      BinaryWriter bw;
      bw.put_uint8_t((uint8_t)pref);
      return bw.getData();
   }

   BinaryData rawHead_;
   BinaryData headHashLE_;
   BinaryData headHashBE_;

   BinaryData rawBlock_;

   BinaryData rawTx0_;
   BinaryData rawTx1_;

   BinaryData rawTxUnfrag_;
   BinaryData rawTxFragged_;
   BinaryData rawTxOut0_;
   BinaryData rawTxOut1_;

   StoredHeader sbh_;
};

////////////////////////////////////////////////////////////////////////////////
TEST_F(StoredBlockObjTest, StoredObjNoInit)
{
   StoredHeader        sbh;
   StoredTx            stx;
   StoredTxOut         stxo;

   EXPECT_FALSE( sbh.isInitialized() );
   EXPECT_FALSE( stx.isInitialized() );
   EXPECT_FALSE( stxo.isInitialized() );
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(StoredBlockObjTest, LengthUnfrag)
{
   StoredTx tx;
   vector<size_t> offin, offout;

   uint32_t lenUnfrag = BtcUtils::StoredTxCalcLength( rawTxUnfrag_.getPtr(),
      rawTxUnfrag_.getSize(), false,  &offin, &offout, nullptr);

   ASSERT_EQ(lenUnfrag,  438ULL);

   ASSERT_EQ(offin.size(),    3ULL);
   EXPECT_EQ(offin[0],        5ULL);
   EXPECT_EQ(offin[1],      184ULL);
   EXPECT_EQ(offin[2],      365ULL);

   ASSERT_EQ(offout.size(),   3ULL);
   EXPECT_EQ(offout[0],     366ULL);
   EXPECT_EQ(offout[1],     400ULL);
   EXPECT_EQ(offout[2],     434ULL);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(StoredBlockObjTest, LengthFragged)
{
   vector<size_t> offin, offout;

   uint32_t lenFragged = BtcUtils::StoredTxCalcLength(rawTxFragged_.getPtr(),
      rawTxFragged_.getSize(), true, &offin, &offout, nullptr);

   ASSERT_EQ(lenFragged, 370ULL);

   ASSERT_EQ(offin.size(),    3ULL);
   EXPECT_EQ(offin[0],        5ULL);
   EXPECT_EQ(offin[1],      184ULL);
   EXPECT_EQ(offin[2],      365ULL);
   
   ASSERT_EQ(offout.size(),   3ULL);
   EXPECT_EQ(offout[0],     366ULL);
   EXPECT_EQ(offout[1],     366ULL);
   EXPECT_EQ(offout[2],     366ULL);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(StoredBlockObjTest, BlkDataKeys)
{
   const uint32_t hgt = 0x001a332b;
   const uint8_t  dup = 0x01;
   const uint16_t tix = 0x0102;
   const uint16_t tox = 0x0021;
   
   EXPECT_EQ(DBUtils::getBlkDataKey(hgt, dup),
      READHEX("031a332b01"));
   EXPECT_EQ(DBUtils::getBlkDataKey(hgt, dup, tix),
      READHEX("031a332b010102"));
   EXPECT_EQ(DBUtils::getBlkDataKey(hgt, dup, tix, tox),
      READHEX("031a332b0101020021"));

   EXPECT_EQ(DBUtils::getBlkDataKeyNoPrefix(hgt, dup),
      READHEX("1a332b01"));
   EXPECT_EQ(DBUtils::getBlkDataKeyNoPrefix(hgt, dup, tix),
      READHEX("1a332b010102"));
   EXPECT_EQ(DBUtils::getBlkDataKeyNoPrefix(hgt, dup, tix, tox),
      READHEX("1a332b0101020021"));
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(StoredBlockObjTest, ReadBlkKeyData)
{
   BinaryData TXP  = WRITE_UINT8_BE((uint8_t)DbPrefix::TXDATA);
   BinaryData key5p = TXP + READHEX("01e078""0f");
   BinaryData key7p = TXP + READHEX("01e078""0f""0007");
   BinaryData key9p = TXP + READHEX("01e078""0f""0007""0001");
   BinaryData key5 =        READHEX("01e078""0f");
   BinaryData key7 =        READHEX("01e078""0f""0007");
   BinaryData key9 =        READHEX("01e078""0f""0007""0001");
   BinaryRefReader brr;

   uint32_t hgt;
   uint8_t  dup;
   uint16_t txi;
   uint16_t txo;

   BLKDATA_TYPE bdtype;

   /////////////////////////////////////////////////////////////////////////////
   // 5 bytes, with prefix
   brr.setNewData(key5p);
   bdtype = DBUtils::readBlkDataKey(brr, hgt, dup);
   EXPECT_EQ( hgt, 123000ULL);
   EXPECT_EQ( dup, 15);
   EXPECT_EQ( brr.getSizeRemaining(), 0ULL);
   EXPECT_EQ( bdtype, BLKDATA_TYPE::Header);

   brr.setNewData(key5p);
   bdtype = DBUtils::readBlkDataKey(brr, hgt, dup, txi);
   EXPECT_EQ( hgt, 123000ULL);
   EXPECT_EQ( dup, 15);
   EXPECT_EQ( txi, UINT16_MAX);
   EXPECT_EQ( brr.getSizeRemaining(), 0ULL);
   EXPECT_EQ( bdtype, BLKDATA_TYPE::Header);
   
   brr.setNewData(key5p);
   bdtype = DBUtils::readBlkDataKey(brr, hgt, dup, txi, txo);
   EXPECT_EQ( hgt, 123000ULL);
   EXPECT_EQ( dup, 15);
   EXPECT_EQ( txi, UINT16_MAX);
   EXPECT_EQ( txo, UINT16_MAX);
   EXPECT_EQ( brr.getSizeRemaining(), 0ULL);
   EXPECT_EQ( bdtype, BLKDATA_TYPE::Header);

   /////////////////////////////////////////////////////////////////////////////
   // 7 bytes, with prefix
   brr.setNewData(key7p);
   bdtype = DBUtils::readBlkDataKey(brr, hgt, dup);
   EXPECT_EQ( hgt, 123000ULL);
   EXPECT_EQ( dup, 15);
   EXPECT_EQ( brr.getSizeRemaining(), 0ULL);
   EXPECT_EQ( bdtype, BLKDATA_TYPE::Tx);

   brr.setNewData(key7p);
   bdtype = DBUtils::readBlkDataKey(brr, hgt, dup, txi);
   EXPECT_EQ( hgt, 123000ULL);
   EXPECT_EQ( dup, 15);
   EXPECT_EQ( txi, 7);
   EXPECT_EQ( brr.getSizeRemaining(), 0ULL);
   EXPECT_EQ( bdtype, BLKDATA_TYPE::Tx);
   
   brr.setNewData(key7p);
   bdtype = DBUtils::readBlkDataKey(brr, hgt, dup, txi, txo);
   EXPECT_EQ( hgt, 123000ULL);
   EXPECT_EQ( dup, 15);
   EXPECT_EQ( txi, 7);
   EXPECT_EQ( txo, UINT16_MAX);
   EXPECT_EQ( brr.getSizeRemaining(), 0ULL);
   EXPECT_EQ( bdtype, BLKDATA_TYPE::Tx);


   /////////////////////////////////////////////////////////////////////////////
   // 9 bytes, with prefix
   brr.setNewData(key9p);
   bdtype = DBUtils::readBlkDataKey(brr, hgt, dup);
   EXPECT_EQ( hgt,     123000ULL);
   EXPECT_EQ( dup,         15);
   EXPECT_EQ( brr.getSizeRemaining(), 0ULL);
   EXPECT_EQ( bdtype, BLKDATA_TYPE::TxOut);

   brr.setNewData(key9p);
   bdtype = DBUtils::readBlkDataKey(brr, hgt, dup, txi);
   EXPECT_EQ( hgt,     123000ULL);
   EXPECT_EQ( dup,         15);
   EXPECT_EQ( txi,          7);
   EXPECT_EQ( brr.getSizeRemaining(), 0ULL);
   EXPECT_EQ( bdtype, BLKDATA_TYPE::TxOut);
   
   brr.setNewData(key9p);
   bdtype = DBUtils::readBlkDataKey(brr, hgt, dup, txi, txo);
   EXPECT_EQ( hgt,     123000ULL);
   EXPECT_EQ( dup,         15);
   EXPECT_EQ( txi,          7);
   EXPECT_EQ( txo,          1);
   EXPECT_EQ( brr.getSizeRemaining(), 0ULL);
   EXPECT_EQ( bdtype, BLKDATA_TYPE::TxOut);


   /////////////////////////////////////////////////////////////////////////////
   // 5 bytes, no prefix
   brr.setNewData(key5);
   bdtype = DBUtils::readBlkDataKeyNoPrefix(brr, hgt, dup);
   EXPECT_EQ( hgt,     123000ULL);
   EXPECT_EQ( dup,         15);
   EXPECT_EQ( brr.getSizeRemaining(), 0ULL);
   EXPECT_EQ( bdtype, BLKDATA_TYPE::Header);

   brr.setNewData(key5);
   bdtype = DBUtils::readBlkDataKeyNoPrefix(brr, hgt, dup, txi);
   EXPECT_EQ( hgt,     123000ULL);
   EXPECT_EQ( dup,         15);
   EXPECT_EQ( txi, UINT16_MAX);
   EXPECT_EQ( brr.getSizeRemaining(), 0ULL);
   EXPECT_EQ( bdtype, BLKDATA_TYPE::Header);
   
   brr.setNewData(key5);
   bdtype = DBUtils::readBlkDataKeyNoPrefix(brr, hgt, dup, txi, txo);
   EXPECT_EQ( hgt,     123000ULL);
   EXPECT_EQ( dup,         15);
   EXPECT_EQ( txi, UINT16_MAX);
   EXPECT_EQ( txo, UINT16_MAX);
   EXPECT_EQ( brr.getSizeRemaining(), 0ULL);
   EXPECT_EQ( bdtype, BLKDATA_TYPE::Header);


   /////////////////////////////////////////////////////////////////////////////
   // 7 bytes, no prefix
   brr.setNewData(key7);
   bdtype = DBUtils::readBlkDataKeyNoPrefix(brr, hgt, dup);
   EXPECT_EQ( hgt,     123000ULL);
   EXPECT_EQ( dup,         15);
   EXPECT_EQ( brr.getSizeRemaining(), 0ULL);
   EXPECT_EQ( bdtype, BLKDATA_TYPE::Tx);

   brr.setNewData(key7);
   bdtype = DBUtils::readBlkDataKeyNoPrefix(brr, hgt, dup, txi);
   EXPECT_EQ( hgt,     123000ULL);
   EXPECT_EQ( dup,         15);
   EXPECT_EQ( txi,          7);
   EXPECT_EQ( brr.getSizeRemaining(), 0ULL);
   EXPECT_EQ( bdtype, BLKDATA_TYPE::Tx);

   brr.setNewData(key7);
   bdtype = DBUtils::readBlkDataKeyNoPrefix(brr, hgt, dup, txi, txo);
   EXPECT_EQ( hgt,     123000ULL);
   EXPECT_EQ( dup,         15);
   EXPECT_EQ( txi,          7);
   EXPECT_EQ( txo, UINT16_MAX);
   EXPECT_EQ( brr.getSizeRemaining(), 0ULL);
   EXPECT_EQ( bdtype, BLKDATA_TYPE::Tx);


   /////////////////////////////////////////////////////////////////////////////
   // 9 bytes, no prefix
   brr.setNewData(key9);
   bdtype = DBUtils::readBlkDataKeyNoPrefix(brr, hgt, dup);
   EXPECT_EQ( hgt,     123000ULL);
   EXPECT_EQ( dup,         15);
   EXPECT_EQ( brr.getSizeRemaining(), 0ULL);
   EXPECT_EQ( bdtype, BLKDATA_TYPE::TxOut);

   brr.setNewData(key9);
   bdtype = DBUtils::readBlkDataKeyNoPrefix(brr, hgt, dup, txi);
   EXPECT_EQ( hgt,     123000ULL);
   EXPECT_EQ( dup,         15);
   EXPECT_EQ( txi,          7);
   EXPECT_EQ( brr.getSizeRemaining(), 0ULL);
   EXPECT_EQ( bdtype, BLKDATA_TYPE::TxOut);

   brr.setNewData(key9);
   bdtype = DBUtils::readBlkDataKeyNoPrefix(brr, hgt, dup, txi, txo);
   EXPECT_EQ( hgt,     123000ULL);
   EXPECT_EQ( dup,         15);
   EXPECT_EQ( txi,          7);
   EXPECT_EQ( txo,          1);
   EXPECT_EQ( brr.getSizeRemaining(), 0ULL);
   EXPECT_EQ( bdtype, BLKDATA_TYPE::TxOut);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(StoredBlockObjTest, SHeaderUnserialize)
{
   // SetUp already contains sbh_.unserialize(rawHead_);
   EXPECT_TRUE( sbh_.isInitialized());
   EXPECT_FALSE(sbh_.haveFullBlock());
   EXPECT_EQ(   sbh_.numTx,       UINT32_MAX);
   EXPECT_EQ(   sbh_.numBytes,    UINT32_MAX);
   EXPECT_EQ(   sbh_.stxMap.size(), 0ULL);
}

TEST_F(StoredBlockObjTest, SHeaderDBSerFull_H)
{
   // SetUp already contains sbh_.unserialize(rawHead_);
   sbh_.numTx           = 15;
   sbh_.numBytes        = 0xdeadbeef;
   sbh_.fileID          = 25;
   sbh_.offset          = 0xffffeeee;

   // numBytes | numTx | offset | fileID | isMerkleValid
   BinaryData last3 = READHEX("efbeadde0f000000" "eeeeffff000000001900" "01");
   EXPECT_EQ(serializeDBValue(sbh_), rawHead_ + last3);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(StoredBlockObjTest, STxUnserUnfrag)
{
   Tx regTx(rawTx0_);

   StoredTx stx;
   stx.createFromTx(regTx, false);

   EXPECT_TRUE( stx.isInitialized());
   EXPECT_TRUE( stx.haveAllTxOut());
   EXPECT_FALSE(stx.isFragged);
   EXPECT_EQ(   stx.version, 1ULL);
   EXPECT_EQ(   stx.txIndex, UINT16_MAX);
   EXPECT_EQ(   stx.dataCopy.getSize(), 258ULL);
   EXPECT_EQ(   stx.numBytes, 258ULL);
   EXPECT_EQ(   stx.fragBytes, 190ULL);

   ASSERT_EQ(   stx.stxoMap.size(), 2ULL);
   EXPECT_TRUE( stx.stxoMap[0].isInitialized());
   EXPECT_TRUE( stx.stxoMap[1].isInitialized());
   EXPECT_EQ(   stx.stxoMap[0].txIndex, UINT16_MAX);
   EXPECT_EQ(   stx.stxoMap[1].txIndex, UINT16_MAX);
   EXPECT_EQ(   stx.stxoMap[0].txOutIndex, 0);
   EXPECT_EQ(   stx.stxoMap[1].txOutIndex, 1);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(StoredBlockObjTest, STxUnserFragged)
{
   Tx regTx(rawTx0_);

   StoredTx stx;
   stx.createFromTx(regTx, true);

   EXPECT_TRUE( stx.isInitialized());
   EXPECT_TRUE( stx.haveAllTxOut());
   EXPECT_TRUE( stx.isFragged);
   EXPECT_EQ(   stx.version, 1ULL);
   EXPECT_EQ(   stx.txIndex, UINT16_MAX);
   EXPECT_EQ(   stx.dataCopy.getSize(), 190ULL);

   ASSERT_EQ(   stx.stxoMap.size(), 2ULL);
   EXPECT_TRUE( stx.stxoMap[0].isInitialized());
   EXPECT_TRUE( stx.stxoMap[1].isInitialized());
   EXPECT_EQ(   stx.stxoMap[0].txIndex, UINT16_MAX);
   EXPECT_EQ(   stx.stxoMap[1].txIndex, UINT16_MAX);
   EXPECT_EQ(   stx.stxoMap[0].txOutIndex, 0);
   EXPECT_EQ(   stx.stxoMap[1].txOutIndex, 1);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(StoredBlockObjTest, STxReconstruct)
{
   StoredTx stx;

   // Reconstruct an unfragged tx
   Tx regTx{rawTx0_};
   stx.createFromTx(regTx, false);

   auto reconTx = stx.getTxCopy(Types::INVALID_BLOCK_ID);
   EXPECT_EQ(reconTx.serialize(),   rawTx0_);
   EXPECT_EQ(stx.getSerializedTx(), rawTx0_);

   // Reconstruct an fragged tx
   Tx regTx2{rawTx0_};
   stx.createFromTx(regTx2, true);

   auto reconTx2 = stx.getTxCopy(Types::INVALID_BLOCK_ID);
   EXPECT_EQ(reconTx2.serialize(),   rawTx0_);
   EXPECT_EQ(stx.getSerializedTx(), rawTx0_);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(StoredBlockObjTest, STxSerUnfragToFrag)
{
   StoredTx stx;
   stx.unserialize(rawTxUnfrag_);

   EXPECT_EQ(stx.getSerializedTx(),        rawTxUnfrag_);
   EXPECT_EQ(stx.getSerializedTxFragged(), rawTxFragged_);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(StoredBlockObjTest, STxSerDBValue_1)
{
   Tx origTx(rawTxUnfrag_);

   StoredTx stx;
   stx.unserialize(rawTxUnfrag_);

   BinaryData  first2  = READHEX("97024800"); // little-endian, of course
   BinaryData  txHash  = origTx.getThisHash();
   BinaryData  fragged = stx.getSerializedTxFragged();
   BinaryData  output  = first2 + txHash + fragged;
   EXPECT_EQ(serializeDBValue(stx, ARMORY_DB_TYPE::Full), output);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(StoredBlockObjTest, STxUnserDBValue_1)
{
   Tx origTx(rawTxUnfrag_);

   BinaryData toUnser = READHEX(
      "97024800e471262336aa67391e57c8c6fe03bae29734079e06ff75c7fa4d0a873c83"
      "f03c01000000020044fbc929d78e4203eed6f1d3d39c0157d8e5c100bbe08867"
      "79c0ebf6a69324010000008a47304402206568144ed5e7064d6176c74738b04c"
      "08ca19ca54ddeb480084b77f45eebfe57802207927d6975a5ac0e1bb36f5c053"
      "56dcda1f521770511ee5e03239c8e1eecf3aed0141045d74feae58c4c36d7c35"
      "beac05eddddc78b3ce4b02491a2eea72043978056a8bc439b99ddaad327207b0"
      "9ef16a8910828e805b0cc8c11fba5caea2ee939346d7ffffffff45c866b219b1"
      "76952508f8e5aea728f950186554fc4a5807e2186a8e1c4009e5000000008c49"
      "3046022100bd5d41662f98cfddc46e86ea7e4a3bc8fe9f1dfc5c4836eaf7df58"
      "2596cfe0e9022100fc459ae4f59b8279d679003b88935896acd10021b6e2e461"
      "9377e336b5296c5e014104c00bab76a708ba7064b2315420a1c533ca9945eeff"
      "9754cdc574224589e9113469b4e71752146a10028079e04948ecdf70609bf1b9"
      "801f6b73ab75947ac339e5ffffffff0200000000");

   BinaryRefReader brr(toUnser);

   StoredTx stx;
   stx.unserializeDBValue(brr);

   EXPECT_TRUE( stx.isInitialized());
   EXPECT_EQ(   stx.thisHash,    origTx.getThisHash());
   EXPECT_EQ(   stx.lockTime,    origTx.getLockTime());
   EXPECT_EQ(   stx.dataCopy,    rawTxFragged_);
   EXPECT_TRUE( stx.isFragged);
   EXPECT_EQ(   stx.version,     1ULL);
   EXPECT_EQ(   stx.txIndex,     UINT16_MAX);
   EXPECT_EQ(   stx.numTxOut,    origTx.getNumTxOut());
   EXPECT_EQ(   stx.numBytes,    UINT32_MAX);
   EXPECT_EQ(   stx.fragBytes,   370ULL);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(StoredBlockObjTest, STxUnserDBValue_2)
{
   Tx origTx(rawTxUnfrag_);

   BinaryData toUnser = READHEX(
      "97024400e471262336aa67391e57c8c6fe03bae29734079e06ff75c7fa4d0a873c83"
      "f03c01000000020044fbc929d78e4203eed6f1d3d39c0157d8e5c100bbe08867"
      "79c0ebf6a69324010000008a47304402206568144ed5e7064d6176c74738b04c"
      "08ca19ca54ddeb480084b77f45eebfe57802207927d6975a5ac0e1bb36f5c053"
      "56dcda1f521770511ee5e03239c8e1eecf3aed0141045d74feae58c4c36d7c35"
      "beac05eddddc78b3ce4b02491a2eea72043978056a8bc439b99ddaad327207b0"
      "9ef16a8910828e805b0cc8c11fba5caea2ee939346d7ffffffff45c866b219b1"
      "76952508f8e5aea728f950186554fc4a5807e2186a8e1c4009e5000000008c49"
      "3046022100bd5d41662f98cfddc46e86ea7e4a3bc8fe9f1dfc5c4836eaf7df58"
      "2596cfe0e9022100fc459ae4f59b8279d679003b88935896acd10021b6e2e461"
      "9377e336b5296c5e014104c00bab76a708ba7064b2315420a1c533ca9945eeff"
      "9754cdc574224589e9113469b4e71752146a10028079e04948ecdf70609bf1b9"
      "801f6b73ab75947ac339e5ffffffff02ac4c8bd5000000001976a9148dce8946"
      "f1c7763bb60ea5cf16ef514cbed0633b88ac002f6859000000001976a9146a59"
      "ac0e8f553f292dfe5e9f3aaa1da93499c15e88ac00000000");

   BinaryRefReader brr(toUnser);

   StoredTx stx;
   stx.unserializeDBValue(brr);

   EXPECT_TRUE( stx.isInitialized());
   EXPECT_EQ(   stx.thisHash,    origTx.getThisHash());
   EXPECT_EQ(   stx.lockTime,    origTx.getLockTime());
   EXPECT_EQ(   stx.dataCopy,    rawTxUnfrag_);
   EXPECT_FALSE(stx.isFragged);
   EXPECT_EQ(   stx.version,     1ULL);
   EXPECT_EQ(   stx.txIndex,     UINT16_MAX);
   EXPECT_EQ(   stx.numTxOut,    origTx.getNumTxOut());
   EXPECT_EQ(   stx.numBytes,    origTx.getSize());
   EXPECT_EQ(   stx.fragBytes,   370ULL);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(StoredBlockObjTest, STxUnserDBValue_Truncated)
{
   /*
   Full tx db value (flags, hash, tx) that announces 1 txout but ends
   right after the txout count. The value is read from a larger buffer:
   the parser has to stop at the end of the value, not run into the
   bytes that follow it.
   */
   BinaryData dbVal = READHEX(
      "97024400"
      "0000000000000000000000000000000000000000000000000000000000000000"
      "01000000"
      "01"
      "1111111111111111111111111111111111111111111111111111111111111111"
      "00000000"
      "00"
      "ffffffff"
      "01");

   BinaryData buffer = dbVal;
   buffer.append(READHEX(
      "0000000000000000000000000000000000000000000000000000000000000000"
      "0000000000000000000000000000000000000000000000000000000000000000"));

   StoredTx stx;
   EXPECT_THROW(
      stx.unserializeDBValue(BinaryDataRef(buffer.getPtr(), dbVal.getSize())),
      BtcUtils::BlockDeserializingException);
   EXPECT_FALSE(stx.isInitialized());
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(StoredBlockObjTest, STxOutUnserialize)
{
   StoredTxOut stxo0, stxo1;

   stxo0.unserialize(rawTxOut0_);
   stxo1.unserialize(rawTxOut1_);
   TxOut txo0{rawTxOut0_};
   TxOut txo1{rawTxOut1_};

   uint64_t val0 = READ_UINT64_HEX_LE("ac4c8bd500000000");
   uint64_t val1 = READ_UINT64_HEX_LE("002f685900000000");

   EXPECT_EQ(stxo0.getSerializedTxOut(), rawTxOut0_);
   EXPECT_EQ(stxo0.getSerializedTxOut(), txo0.serialize());
   EXPECT_EQ(stxo1.getSerializedTxOut(), rawTxOut1_);
   EXPECT_EQ(stxo1.getSerializedTxOut(), txo1.serialize());

   EXPECT_EQ(stxo0.getValue(), val0);
   EXPECT_EQ(stxo1.getValue(), val1);

   TxOut txoRecon = stxo0.getTxOutCopy();
   EXPECT_EQ(txoRecon.serialize(), rawTxOut0_);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(StoredBlockObjTest, STxOutSerDBValue_1)
{
   StoredTxOut stxo0;
   stxo0.unserialize(rawTxOut0_);
   stxo0.txVersion = 1;
   EXPECT_EQ(serializeDBValue(stxo0),
      READHEX("97024000") + rawTxOut0_);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(StoredBlockObjTest, STxOutUnserDBValue_1)
{
   BinaryData input = READHEX( "97024000ac4c8bd5000000001976a9148dce8946f1c7763b"
      "b60ea5cf16ef514cbed0633b88ac");
   StoredTxOut stxo;
   stxo.unserializeDBValue(input);

   EXPECT_TRUE( stxo.isInitialized());
   EXPECT_EQ(   stxo.txVersion, 1ULL);
   EXPECT_EQ(   stxo.dataCopy, rawTxOut0_);
   EXPECT_EQ(   stxo.txIndex, UINT16_MAX);
   EXPECT_EQ(   stxo.txOutIndex, UINT16_MAX);
   EXPECT_FALSE(stxo.isCoinbase);
   EXPECT_EQ(   stxo.unserArmVer, 0x9702);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(StoredBlockObjTest, STxOutUnserDBValue_2)
{
   BinaryData input = READHEX("9702a000ac4c8bd5000000001976a9148dce8946f1c7763b"
      "b60ea5cf16ef514cbed0633b88ac01a086017f000f00");
   StoredTxOut stxo;
   stxo.unserializeDBValue(input);

   EXPECT_TRUE( stxo.isInitialized());
   EXPECT_EQ(   stxo.txVersion, 2ULL);
   EXPECT_EQ(   stxo.dataCopy, rawTxOut0_);
   EXPECT_EQ(   stxo.txIndex, UINT16_MAX);
   EXPECT_EQ(   stxo.txOutIndex, UINT16_MAX);
   EXPECT_TRUE(stxo.isCoinbase);
   EXPECT_EQ(   stxo.unserArmVer, 0x9702);
}

////////////////////////////////////////////////////////////////////////////////
class LMDBTest : public ::testing::Test
{
protected:
   void SetUp() override
   {
      homedir_ = std::filesystem::path("./fakehomedir");
      FileUtils::removeDirectory(homedir_);
      FileUtils::createDirectory(homedir_ / "databases");

      zeros_ = READHEX("00000000");
      Config::reset();
      Config::parseArgs({
         "--datadir=./fakehomedir",
         "--offline" },
         Config::ProcessType::DB);

      magic_ = Config::BitcoinSettings::getMagicBytes();
      iface_ = new LMDBBlockDatabase(Config::Pathing::dbDir());

      rawHead_ = READHEX(
         "01000000"
         "1d8f4ec0443e1f19f305e488c1085c95de7cc3fd25e0d2c5bb5d000000000000"
         "9762547903d36881a86751f3f5049e23050113f779735ef82734ebf0b4450081"
         "d8c8c84d"
         "b3936a1a"
         "334b035b");
      headHashLE_ = READHEX(
         "1195e67a7a6d0674bbd28ae096d602e1f038c8254b49dfe79d47000000000000");
      headHashBE_ = READHEX(
         "000000000000479de7df494b25c838f0e102d696e08ad2bb74066d7a7ae69511");

      rawTx0_ = READHEX(
         "01000000016290dce984203b6a5032e543e9e272d8bce934c7de4d15fa0fe44d"
         "d49ae4ece9010000008b48304502204f2fa458d439f957308bca264689aa175e"
         "3b7c5f78a901cb450ebd20936b2c500221008ea3883a5b80128e55c9c6070aa6"
         "264e1e0ce3d18b7cd7e85108ce3d18b7419a0141044202550a5a6d3bb81549c4"
         "a7803b1ad59cdbba4770439a4923624a8acfc7d34900beb54a24188f7f0a4068"
         "9d905d4847cc7d6c8d808a457d833c2d44ef83f76bffffffff0242582c0a0000"
         "00001976a914c1b4695d53b6ee57a28647ce63e45665df6762c288ac80d1f008"
         "000000001976a9140e0aec36fe2545fb31a41164fb6954adcd96b34288ac0000"
         "0000");
      rawTx1_ = READHEX(
         "0100000001f658dbc28e703d86ee17c9a2d3b167a8508b082fa0745f55be5144"
         "a4369873aa010000008c49304602210041e1186ca9a41fdfe1569d5d807ca7ff"
         "6c5ffd19d2ad1be42f7f2a20cdc8f1cc0221003366b5d64fe81e53910e156914"
         "091d12646bc0d1d662b7a65ead3ebe4ab8f6c40141048d103d81ac9691cf13f3"
         "fc94e44968ef67b27f58b27372c13108552d24a6ee04785838f34624b294afee"
         "83749b64478bb8480c20b242c376e77eea2b3dc48b4bffffffff0200e1f50500"
         "0000001976a9141b00a2f6899335366f04b277e19d777559c35bc888ac40aeeb"
         "02000000001976a9140e0aec36fe2545fb31a41164fb6954adcd96b34288ac00"
         "000000");

      rawBlock_ = READHEX(
         // Header
         "01000000eb10c9a996a2340a4d74eaab41421ed8664aa49d18538bab59010000"
         "000000005a2f06efa9f2bd804f17877537f2080030cadbfa1eb50e02338117cc"
         "604d91b9b7541a4ecfbb0a1a64f1ade7"
         // 3 transactions
         "03"
         ///// Tx0, version
         "01000000"
         "01"
         // Tx0, Txin0
         "0000000000000000000000000000000000000000000000000000000000000000"
         "ffffffff"
         "08""04cfbb0a1a02360a""ffffffff"  
         // Tx0, 1 TxOut
         "01"
         // Tx0, TxOut0
         "00f2052a01000000"
         "434104c2239c4eedb3beb26785753463be3ec62b82f6acd62efb65f452f8806f"
         "2ede0b338e31d1f69b1ce449558d7061aa1648ddc2bf680834d3986624006a27"
         "2dc21cac"
         // Tx0, Locktime
         "00000000"
         ///// Tx1, Version
         "01000000"
         // Tx1, 3 txins
         "03"
         // Tx1, TxIn0
         "e8caa12bcb2e7e86499c9de49c45c5a1c6167ea4b894c8c83aebba1b6100f343"
         "01000000"
         "8c493046022100e2f5af5329d1244807f8347a2c8d9acc55a21a5db769e9274e"
         "7e7ba0bb605b26022100c34ca3350df5089f3415d8af82364d7f567a6a297fcc"
         "2c1d2034865633238b8c014104129e422ac490ddfcb7b1c405ab9fb42441246c"
         "4bca578de4f27b230de08408c64cad03af71ee8a3140b40408a7058a1984a9f2"
         "46492386113764c1ac132990d1""ffffffff" 
         // Tx1, TxIn1
         "5b55c18864e16c08ef9989d31c7a343e34c27c30cd7caa759651b0e08cae0106"
         "00000000"
         "8c4930460221009ec9aa3e0caf7caa321723dea561e232603e00686d4bfadf46"
         "c5c7352b07eb00022100a4f18d937d1e2354b2e69e02b18d11620a6a9332d563"
         "e9e2bbcb01cee559680a014104411b35dd963028300e36e82ee8cf1b0c8d5bf1"
         "fc4273e970469f5cb931ee07759a2de5fef638961726d04bd5eb4e5072330b9b"
         "371e479733c942964bb86e2b22""ffffffff" 
         // Tx1, TxIn2
         "3de0c1e913e6271769d8c0172cea2f00d6d3240afc3a20f9fa247ce58af30d2a"
         "01000000"
         "8c493046022100b610e169fd15ac9f60fe2b507529281cf2267673f4690ba428"
         "cbb2ba3c3811fd022100ffbe9e3d71b21977a8e97fde4c3ba47b896d08bc09ec"
         "b9d086bb59175b5b9f03014104ff07a1833fd8098b25f48c66dcf8fde34cbdbc"
         "c0f5f21a8c2005b160406cbf34cc432842c6b37b2590d16b165b36a3efc9908d"
         "65fb0e605314c9b278f40f3e1a""ffffffff" 
         // Tx1, 2 TxOuts
         "02"
         // Tx1, TxOut0
         "40420f0000000000""19""76a914adfa66f57ded1b655eb4ccd96ee07ca62bc1ddfd88ac"
         // Tx1, TxOut1
         "007d6a7d04000000""19""76a914981a0c9ae61fa8f8c96ae6f8e383d6e07e77133e88ac"
         // Tx1 Locktime
         "00000000"
         ///// Tx2 Version
         "01000000"
         // Tx2 1 TxIn
         "01"
         "38e7586e0784280df58bd3dc5e3d350c9036b1ec4107951378f45881799c92a4"
         "00000000"
         "8a47304402207c945ae0bbdaf9dadba07bdf23faa676485a53817af975ddf85a"
         "104f764fb93b02201ac6af32ddf597e610b4002e41f2de46664587a379a01613"
         "23a85389b4f82dda014104ec8883d3e4f7a39d75c9f5bb9fd581dc9fb1b7cdf7"
         "d6b5a665e4db1fdb09281a74ab138a2dba25248b5be38bf80249601ae688c90c"
         "6e0ac8811cdb740fcec31d""ffffffff" 
         // Tx2, 2 TxOuts
         "02"
         // Tx2, TxOut0
         "2f66ac6105000000""19""76a914964642290c194e3bfab661c1085e47d67786d2d388ac"
         // Tx2, TxOut1
         "2f77e20000000000""19""76a9141486a7046affd935919a3cb4b50a8a0c233c286c88ac"
         // Tx2 Locktime
         "00000000");

      rawTxUnfrag_ = READHEX(
         // Version
         "01000000"
         // NumTxIn
         "02"
         // Start TxIn0
         "0044fbc929d78e4203eed6f1d3d39c0157d8e5c100bbe0886779c0"
         "ebf6a69324010000008a47304402206568144ed5e7064d6176c74738b04c08ca"
         "19ca54ddeb480084b77f45eebfe57802207927d6975a5ac0e1bb36f5c05356dc"
         "da1f521770511ee5e03239c8e1eecf3aed0141045d74feae58c4c36d7c35beac"
         "05eddddc78b3ce4b02491a2eea72043978056a8bc439b99ddaad327207b09ef1"
         "6a8910828e805b0cc8c11fba5caea2ee939346d7ffffffff"
         // Start TxIn1
         "45c866b219b17695"
         "2508f8e5aea728f950186554fc4a5807e2186a8e1c4009e5000000008c493046"
         "022100bd5d41662f98cfddc46e86ea7e4a3bc8fe9f1dfc5c4836eaf7df582596"
         "cfe0e9022100fc459ae4f59b8279d679003b88935896acd10021b6e2e4619377"
         "e336b5296c5e014104c00bab76a708ba7064b2315420a1c533ca9945eeff9754"
         "cdc574224589e9113469b4e71752146a10028079e04948ecdf70609bf1b9801f"
         "6b73ab75947ac339e5ffffffff"
         // NumTxOut
         "02"
         // Start TxOut0
         "ac4c8bd5000000001976a9148dce8946f1c7763bb60ea5cf16ef514cbed0633b88ac"
         // Start TxOut1
         "002f6859000000001976a9146a59ac0e8f553f292dfe5e9f3aaa1da93499c15e88ac"
         // Locktime
         "00000000");

      rawTxFragged_ = READHEX(
         // Version
         "01000000"
         // NumTxIn
         "02"
         // Start TxIn0
         "0044fbc929d78e4203eed6f1d3d39c0157d8e5c100bbe0886779c0"
         "ebf6a69324010000008a47304402206568144ed5e7064d6176c74738b04c08ca"
         "19ca54ddeb480084b77f45eebfe57802207927d6975a5ac0e1bb36f5c05356dc"
         "da1f521770511ee5e03239c8e1eecf3aed0141045d74feae58c4c36d7c35beac"
         "05eddddc78b3ce4b02491a2eea72043978056a8bc439b99ddaad327207b09ef1"
         "6a8910828e805b0cc8c11fba5caea2ee939346d7ffffffff"
         // Start TxIn1
         "45c866b219b17695"
         "2508f8e5aea728f950186554fc4a5807e2186a8e1c4009e5000000008c493046"
         "022100bd5d41662f98cfddc46e86ea7e4a3bc8fe9f1dfc5c4836eaf7df582596"
         "cfe0e9022100fc459ae4f59b8279d679003b88935896acd10021b6e2e4619377"
         "e336b5296c5e014104c00bab76a708ba7064b2315420a1c533ca9945eeff9754"
         "cdc574224589e9113469b4e71752146a10028079e04948ecdf70609bf1b9801f"
         "6b73ab75947ac339e5ffffffff"
         // NumTxOut
         "02"
         // ... TxOuts fragged out 
         // Locktime
         "00000000");

      rawTxOut0_ = READHEX(
         // Value
         "ac4c8bd500000000"
         // Script size (var_int)
         "19"
         // Script
         "76""a9""14""8dce8946f1c7763bb60ea5cf16ef514cbed0633b""88""ac");
      rawTxOut1_ = READHEX(
         // Value
         "002f685900000000"
         // Script size (var_int)
         "19"
         // Script
         "76""a9""14""6a59ac0e8f553f292dfe5e9f3aaa1da93499c15e""88""ac");

      sbh_.setHeaderData(rawHead_);
   }

   /////
   void TearDown() override
   {
      // This seem to be the best way to remove a dir tree in C++ (in Linux)
      iface_->closeDatabases();
      delete iface_;
      iface_ = NULL;

      FileUtils::removeDirectory(homedir_);
      Armory::Config::reset();
   }

   /////
   void addOutPairH(BinaryData key, BinaryData val)
   { 
      expectOutH_.push_back( pair<BinaryData,BinaryData>(key,val));
   }

   /////
   void addOutPairB(BinaryData key, BinaryData val)
   { 
      expectOutB_.push_back( pair<BinaryData,BinaryData>(key,val));
   }

   /////
   void replaceTopOutPairB(BinaryData key, BinaryData val)
   { 
      uint32_t last = expectOutB_.size() -1;
      expectOutB_[last] = pair<BinaryData,BinaryData>(key,val);
   }

   /////
   void printOutPairs(void)
   {
      cout << "Num Houts: " << expectOutH_.size() << endl;
      for(uint32_t i=0; i<expectOutH_.size(); i++)
      {
         cout << "   \"" << expectOutH_[i].first.toHexStr() << "\"  ";
         cout << "   \"" << expectOutH_[i].second.toHexStr() << "\"    " << endl;
      }
      cout << "Num Bouts: " << expectOutB_.size() << endl;
      for(uint32_t i=0; i<expectOutB_.size(); i++)
      {
         cout << "   \"" << expectOutB_[i].first.toHexStr() << "\"  ";
         cout << "   \"" << expectOutB_[i].second.toHexStr() << "\"    " << endl;
      }
   }

   /////
   bool compareKVListRange(
      uint32_t startH, uint32_t endplus1H,
      uint32_t startB, uint32_t endplus1B,
      DB_SELECT db2 = DB_SELECT::TXOUTS)
   {
      KVLIST fromDB = iface_->getAllDatabaseEntries(DB_SELECT::HEADERS);

      if (fromDB.size() < endplus1H || expectOutH_.size() < endplus1H) {
         LOGERR << "Headers DB not the correct size";
         LOGERR << "DB  size:  " << (int)fromDB.size();
         LOGERR << "Expected:  " << (int)expectOutH_.size();
         return false;
      }

      for (uint32_t i=startH; i<endplus1H; i++)
         if (fromDB[i].first  != expectOutH_[i].first ||
            fromDB[i].second != expectOutH_[i].second) {
         LOGERR << "Mismatch of DB keys/values: " << i;
         LOGERR << "KEYS: ";
         LOGERR << "   Database:   " << fromDB[i].first.toHexStr();
         LOGERR << "   Expected:   " << expectOutH_[i].first.toHexStr();
         LOGERR << "VALUES: ";
         LOGERR << "   Database:   " << fromDB[i].second.toHexStr();
         LOGERR << "   Expected:   " << expectOutH_[i].second.toHexStr();
         return false;
      }

      fromDB = iface_->getAllDatabaseEntries(db2);
      if (fromDB.size() < endplus1B || expectOutB_.size() < endplus1B) {
         LOGERR << "TXOUTS DB not the correct size";
         LOGERR << "DB  size:  " << (int)fromDB.size();
         LOGERR << "Expected:  " << (int)expectOutB_.size();
         return false;
      }

      for (uint32_t i=startB; i<endplus1B; i++)
         if (fromDB[i].first  != expectOutB_[i].first ||
            fromDB[i].second != expectOutB_[i].second) {
         LOGERR << "Mismatch of DB keys/values: " << i;
         LOGERR << "KEYS: ";
         LOGERR << "   Database:   " << fromDB[i].first.toHexStr();
         LOGERR << "   Expected:   " << expectOutB_[i].first.toHexStr();
         LOGERR << "VALUES: ";
         LOGERR << "   Database:   " << fromDB[i].second.toHexStr();
         LOGERR << "   Expected:   " << expectOutB_[i].second.toHexStr();
         return false;
      }

      return true;
   }

   LMDBBlockDatabase* iface_;
   vector<pair<BinaryData, BinaryData> > expectOutH_;
   vector<pair<BinaryData, BinaryData> > expectOutB_;

   BinaryData magic_;
   BinaryData zeros_;

   std::filesystem::path homedir_;

   BinaryData rawHead_;
   BinaryData headHashLE_;
   BinaryData headHashBE_;
   BinaryData rawBlock_;
   BinaryData rawTx0_;
   BinaryData rawTx1_;
   StoredHeader sbh_;
   BinaryData rawTxUnfrag_;
   BinaryData rawTxFragged_;
   BinaryData rawTxOut0_;
   BinaryData rawTxOut1_;
};

////////////////////////////////////////////////////////////////////////////////
TEST_F(LMDBTest, OpenClose)
{
   //db version | db mode
   BinaryData flags = READHEX("02970000" "0200");
   BinaryData ff = READHEX("ffffffffffffffff");

   iface_->openDatabases();
   ASSERT_TRUE(iface_->databasesAreOpen());

   auto topHash = DBTestUtils::getTopBlockHash(iface_, DB_SELECT::HEADERS);
   EXPECT_FALSE(topHash.valid());

   KVLIST hList = iface_->getAllDatabaseEntries(DB_SELECT::HEADERS);
   ASSERT_EQ(hList.size(), 1);
   EXPECT_EQ(hList[0].first,  READHEX("ffffffff"));
   EXPECT_EQ(hList[0].second, flags + magic_ +
      BtcUtils::EmptyHash + BtcUtils::EmptyHash + ff);
   iface_->closeDatabases();
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(LMDBTest, OpenCloseOpenNominal)
{
   BinaryData flags = READHEX("02970000" "0200");
   BinaryData ff = READHEX("ffffffffffffffff");

   iface_->openDatabases();
   iface_->closeDatabases();
   iface_->openDatabases();
   ASSERT_TRUE(iface_->databasesAreOpen());

   auto topHash = DBTestUtils::getTopBlockHash(iface_, DB_SELECT::HEADERS);
   EXPECT_FALSE(topHash.valid());

   KVLIST hList = iface_->getAllDatabaseEntries(DB_SELECT::HEADERS);
   ASSERT_EQ(hList.size(), 1);
   EXPECT_EQ(hList[0].first,  READHEX("ffffffff"));
   EXPECT_EQ(hList[0].second, flags + magic_ +
      BtcUtils::EmptyHash + BtcUtils::EmptyHash + ff);
   iface_->closeDatabases();
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(LMDBTest, PutGetDelete)
{
   BinaryData flags = READHEX("02970000" "0200");
   BinaryData ff = READHEX("ffffffffffffffff");

   iface_->openDatabases();
   ASSERT_TRUE(iface_->databasesAreOpen());

   auto txh = iface_->beginTransaction(DB_SELECT::HEADERS, LMDB::Mode::ReadWrite);
   auto txH = iface_->beginTransaction(DB_SELECT::TXOUTS, LMDB::Mode::ReadWrite);

   auto getDBVal = [dbtx=txH.get()](BinaryData key)->BinaryDataRef
   {
      auto val = dbtx->get(LMDB::DataRef{key.getSize(), key.getPtr()});
      return {(const uint8_t*)val.data, val.len};
   };

   auto TXDATA = DbPrefix::TXDATA;
   BinaryData DBINFO = StoredDBInfo().getDBKey(0xffff);
   BinaryData PREFIX = WRITE_UINT8_BE((uint8_t)TXDATA);
   BinaryData val0 = flags + magic_ +
      BtcUtils::EmptyHash + BtcUtils::EmptyHash + ff;

   BinaryData commonValue = READHEX("abcd1234");
   LMDB::DataRef commonValueRef{commonValue.getSize(), commonValue.getPtr()};
   BinaryData keyAB = READHEX("0100");
   BinaryData nothing = READHEX("0000");

   addOutPairH(DBINFO, val0);
   ASSERT_TRUE(compareKVListRange(0,1, 0,0));

   txH->insert(LMDB::DataRef{keyAB.getSize(), keyAB.getPtr()}, commonValueRef);
   addOutPairB(keyAB, commonValue);
   ASSERT_TRUE(compareKVListRange(0,1, 0,1));

   auto keyPrefix = PREFIX + keyAB;
   txH->insert(LMDB::DataRef{keyPrefix.getSize(), keyPrefix.getPtr()}, commonValueRef);
   addOutPairB(PREFIX + keyAB, commonValue);
   ASSERT_TRUE( compareKVListRange(0,1, 0,2));

   // Now test a bunch of get* methods
   ASSERT_EQ(getDBVal(PREFIX + keyAB), commonValue);
   ASSERT_TRUE(getDBVal(PREFIX + nothing).empty());
   ASSERT_TRUE(getDBVal(DBINFO).empty());
   ASSERT_EQ(getDBVal(PREFIX + keyAB), commonValue);
   ASSERT_EQ(getDBVal(keyAB), commonValue);

   txH->erase(LMDB::DataRef{keyPrefix.getSize(), keyPrefix.getPtr()});
   ASSERT_TRUE( compareKVListRange(0,1, 0,1));
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(LMDBTest, DISABLED_PutGetBareHeader)
{
   #if 0
   StoredHeader sbh;
   BinaryRefReader brr(rawBlock_);
   sbh.unserializeFullBlock(brr);
   sbh.setKeyData(123000, UINT8_MAX);
   BinaryData header0 = sbh.thisHash;

   ASSERT_TRUE(standardOpenDBs());
   auto txh = iface_->beginTransaction(DB_SELECT::HEADERS, LMDB::Mode::ReadWrite);
   auto txH = iface_->beginTransaction(DB_SELECT::HISTORY, LMDB::Mode::ReadWrite);

   iface_->putBareHeader(sbh);

   // Add a new header and make sure duplicate ID is done correctly
   BinaryData newHeader = READHEX(
      "0000000105d3571220ef5f87c6ac0bc8bf5b33c02a9e6edf83c84d840109592c"
      "0000000027523728e15f5fe1ac507bff92499eada4af8a0c485d5178e3f96568"
      "c18f84994e0e4efc1c0175d646a91ad4");
   BinaryData header1 = BtcUtils::getHash256(newHeader);

   StoredHeader sbh2;
   sbh2.setHeaderData(newHeader);
   sbh2.setKeyData(123000, UINT8_MAX);

   uint8_t newDup = iface_->putBareHeader(sbh2);
   EXPECT_EQ(newDup, 1);
   EXPECT_EQ(sbh2.duplicateID, 1);
   
   // Now add a new, isMainBranch header
   StoredHeader sbh3;
   BinaryData anotherHead = READHEX(
      "010000001d8f4ec0443e1f19f305e488c1085c95de7cc3fd25e0d2c5bb5d0000"
      "000000009762547903d36881a86751f3f5049e23050113f779735ef82734ebf0"
      "b4450081d8c8c84db3936a1a334b035b");
   BinaryData header2 = BtcUtils::getHash256(anotherHead);

   sbh3.setHeaderData(anotherHead);
   sbh3.setKeyData(123000, UINT8_MAX);
   sbh3.isMainBranch = true;
   uint8_t anotherDup = iface_->putBareHeader(sbh3);
   EXPECT_EQ(anotherDup, 2);
   EXPECT_EQ(sbh3.duplicateID, 2);
   EXPECT_EQ(iface_->getValidDupIDForHeight(123000), 0xFF);

   map<unsigned, uint8_t> dupIDs;
   dupIDs.insert(make_pair(sbh3.blockHeight, sbh3.duplicateID));
   iface_->setValidDupIDForHeight(dupIDs);
   
   // Now test getting bare headers
   StoredHeader sbh4;
   iface_->getBareHeader(sbh4, 123000);
   EXPECT_EQ(sbh4.thisHash, header2);
   EXPECT_EQ(sbh4.duplicateID, 2);
   
   iface_->getBareHeader(sbh4, 123000, 1);
   EXPECT_EQ(sbh4.thisHash, header1);
   EXPECT_EQ(sbh4.duplicateID, 1);

   // Re-add the same SBH3, make sure nothing changes
   iface_->putBareHeader(sbh3);
   EXPECT_EQ(sbh3.duplicateID, 2);
   EXPECT_EQ(iface_->getValidDupIDForHeight(123000), 2);
   #endif
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(LMDBTest, DISABLED_PutGetStoredTxHints)
{
   #if 0
   ASSERT_TRUE(standardOpenDBs());
   auto tx = iface_->beginTransaction(DB_SELECT::TXHINTS, LMDB::Mode::ReadWrite);

   BinaryData prefix = READHEX("aabbccdd");

   StoredTxHints sths;
   EXPECT_FALSE(iface_->getStoredTxHints(sths, prefix));

   sths.txHashPrefix = prefix;
   ASSERT_TRUE(iface_->putStoredTxHints(sths));

   BinaryData THP = WRITE_UINT8_BE((uint8_t)DbPrefix::TXHINTS);
   addOutPairB(THP + prefix, READHEX("00"));
   compareKVListRange(0,1, 0,2, DB_SELECT::TXHINTS);

   /////
   sths.dbKeyList.push_back(READHEX("abcd1234ffff"));
   replaceTopOutPairB(THP + prefix,  READHEX("01""abcd1234ffff"));
   EXPECT_TRUE(iface_->putStoredTxHints(sths));
   compareKVListRange(0,1, 0,2, DB_SELECT::TXHINTS);

   /////
   sths.dbKeyList.push_back(READHEX("00002222aaaa"));
   replaceTopOutPairB(THP + prefix,  READHEX("02""abcd1234ffff""00002222aaaa"));
   EXPECT_TRUE(iface_->putStoredTxHints(sths));
   compareKVListRange(0,1, 0,2, DB_SELECT::TXHINTS);

   /////
   sths.preferredDBKey = READHEX("00002222aaaa");
   replaceTopOutPairB(THP + prefix,  READHEX("02""00002222aaaa""abcd1234ffff"));
   EXPECT_TRUE(iface_->putStoredTxHints(sths));
   compareKVListRange(0,1, 0,2, DB_SELECT::TXHINTS);

   // Now test the get methods
   EXPECT_TRUE(iface_->getStoredTxHints(sths, prefix));
   EXPECT_EQ(sths.txHashPrefix,  prefix);
   EXPECT_EQ(sths.dbKeyList.size(), 2ULL);
   EXPECT_EQ(sths.preferredDBKey, READHEX("00002222aaaa"));

   //
   sths.dbKeyList.resize(0);
   sths.preferredDBKey.resize(0);
   EXPECT_TRUE(iface_->putStoredTxHints(sths));
   EXPECT_TRUE(iface_->getStoredTxHints(sths, prefix));
   EXPECT_EQ(sths.txHashPrefix,  prefix);
   EXPECT_EQ(sths.dbKeyList.size(), 0ULL);
   EXPECT_EQ(sths.preferredDBKey.getSize(), 0ULL);
   #endif
}

////////////////////////////////////////////////////////////////////////////////
////////////////////////////////////////////////////////////////////////////////
class TxRefTest : public ::testing::Test
{
protected:
};

////////////////////////////////////////////////////////////////////////////////
TEST_F(TxRefTest, TxRefNoInit)
{
   TxRef txr;
   EXPECT_FALSE(txr.isInitialized());
   //EXPECT_FALSE(txr.isBound());

   EXPECT_TRUE(txr.getDBKey().empty());
   EXPECT_TRUE(txr.getDBKeyRef().empty());
   //EXPECT_EQ(txr.getBlockTimestamp(), UINT32_MAX);
   EXPECT_EQ(txr.getBlockHeight(),    UINT32_MAX);
   EXPECT_EQ(txr.getDuplicateID(),    UINT8_MAX );
   EXPECT_EQ(txr.getTxIndex(),   UINT16_MAX);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(TxRefTest, TxRefKeyParts)
{
   BinaryData    newKey = READHEX("e3c4027f000f");
   BinaryDataRef newRef(newKey);

   TxRef txr{newKey};
   EXPECT_EQ(txr.getDBKey(),    newKey);
   EXPECT_EQ(txr.getDBKeyRef(), newRef);

   EXPECT_EQ(txr.getBlockHeight(),  0xe3c402ULL);
   EXPECT_EQ(txr.getDuplicateID(),  127ULL);
   EXPECT_EQ(txr.getTxIndex(), 15ULL);
}

////////////////////////////////////////////////////////////////////////////////
////////////////////////////////////////////////////////////////////////////////
////////////////////////////////////////////////////////////////////////////////
class TestCryptoECDSA : public ::testing::Test
{
protected:
   /////////////////////////////////////////////////////////////////////////////
   void SetUp() override
   {
      verifyX = SecureBinaryData{READHEX("39a36013301597daef41fbe593a02cc513d0b55527ec2df1050e2e8ff49c85c2")};
      verifyY = SecureBinaryData{READHEX("3cbe7ded0e7ce6a594896b8f62888fdbc5c8821305e2ea42bf01e37300116281")};

      multScalarA = SecureBinaryData{READHEX("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")};
      multScalarB = SecureBinaryData{READHEX("483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8")};
      multRes = SecureBinaryData{READHEX("805714a252d0c0b58910907e85b5b801fff610a36bdf46847a4bf5d9ae2d10ed")};

      multScalar = SecureBinaryData{READHEX("04bfb2dd60fa8921c2a4085ec15507a921f49cdc839f27f0f280e9c1495d44b5")};
      multPointX = SecureBinaryData{READHEX("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")};
      multPointY = SecureBinaryData{READHEX("483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8")};
      multPointRes = SecureBinaryData{READHEX("7f8bd85f90169a606b0b4323c70e5a12e8a89cbc76647b6ed6a39b4b53825214c590a32f111f857573cf8f2c85d969815e4dd35ae0dc9c7e868195c309b8bada")};

      addAX = SecureBinaryData{READHEX("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")};
      addAY = SecureBinaryData{READHEX("483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8")};
      addBX = SecureBinaryData{READHEX("5a784662a4a20a65bf6aab9ae98a6c068a81c52e4b032c0fb5400c706cfccc56")};
      addBY = SecureBinaryData{READHEX("7f717885be239daadce76b568958305183ad616ff74ed4dc219a74c26d35f839")};
      addRes = SecureBinaryData{READHEX("fe2f7c8109d9ae628856d51a02ab25300a8757e088fc336d75cb8dc4cc2ce3339013be71e57c3abeee6ad158646df81d92f8c0778f88100eeb61535f9ff9776d")};

      invAX = SecureBinaryData{READHEX("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")};
      invAY = SecureBinaryData{READHEX("483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8")};
      invRes = SecureBinaryData{READHEX("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798b7c52588d95c3b9aa25b0403f1eef75702e84bb7597aabe663b82f6f04ef2777")};

      compPointPrv1 = SecureBinaryData{READHEX("000f479245fb19a38a1954c5c7c0ebab2f9bdfd96a17563ef28a6a4b1a2a764ef4")};
      compPointPub1 = SecureBinaryData{READHEX("02e8445082a72f29b75ca48748a914df60622a609cacfce8ed0e35804560741d29")};
      uncompPointPub1 = SecureBinaryData{READHEX("04e8445082a72f29b75ca48748a914df60622a609cacfce8ed0e35804560741d292728ad8d58a140050c1016e21f285636a580f4d2711b7fac3957a594ddf416a0")};

      compPointPrv2 = SecureBinaryData{READHEX("00e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35")};
      compPointPub2 = SecureBinaryData{READHEX("0339a36013301597daef41fbe593a02cc513d0b55527ec2df1050e2e8ff49c85c2")};
      uncompPointPub2 = SecureBinaryData{READHEX("0439a36013301597daef41fbe593a02cc513d0b55527ec2df1050e2e8ff49c85c23cbe7ded0e7ce6a594896b8f62888fdbc5c8821305e2ea42bf01e37300116281")};
   }


   /////////////////////////////////////////////////////////////////////////////
   void TearDown() override
   {
      CLEANUP_ALL_TIMERS();
   }


   SecureBinaryData verifyX;
   SecureBinaryData verifyY;

   SecureBinaryData multScalarA;
   SecureBinaryData multScalarB;
   SecureBinaryData multRes;

   SecureBinaryData multScalar;
   SecureBinaryData multPointX;
   SecureBinaryData multPointY;
   SecureBinaryData multPointRes;

   SecureBinaryData addAX;
   SecureBinaryData addAY;
   SecureBinaryData addBX;
   SecureBinaryData addBY;
   SecureBinaryData addRes;

   SecureBinaryData invAX;
   SecureBinaryData invAY;
   SecureBinaryData invRes;

   SecureBinaryData compPointPrv1;
   SecureBinaryData uncompPointPub1;
   SecureBinaryData compPointPub1;
   SecureBinaryData compPointPrv2;
   SecureBinaryData uncompPointPub2;
   SecureBinaryData compPointPub2;
};

// Verify that a point known to be on the secp256k1 curve is recognized as such.
////////////////////////////////////////////////////////////////////////////////
TEST_F(TestCryptoECDSA, VerifySECP256K1Point)
{
   EXPECT_TRUE(Cryptography::ECDSA::verifyPoint(verifyX, verifyY));
}

// Verify that some public keys (compressed and uncompressed) are valid.
////////////////////////////////////////////////////////////////////////////////
TEST_F(TestCryptoECDSA, VerifyPubKeyValidity)
{
   EXPECT_TRUE(Cryptography::ECDSA::verifyPublicKeyValid(compPointPub1));
   EXPECT_TRUE(Cryptography::ECDSA::verifyPublicKeyValid(compPointPub2));
   EXPECT_TRUE(Cryptography::ECDSA::verifyPublicKeyValid(uncompPointPub1));
   EXPECT_TRUE(Cryptography::ECDSA::verifyPublicKeyValid(uncompPointPub2));
}

// Anything that isn't 33 or 65 bytes isn't a public key. Script data gets to
// verifyPublicKeyValid from op_checksig, it used to be copied whole into a
// 65 byte buffer.
////////////////////////////////////////////////////////////////////////////////
TEST_F(TestCryptoECDSA, VerifyPubKeyValidity_WrongSize)
{
   for (size_t size : {200, 72, 66, 64, 34, 32, 1, 0}) {
      BinaryData pubkey;
      pubkey.resize(size);
      if (size > 0) {
         memset(pubkey.getPtr(), 0x41, size);
         pubkey.getPtr()[0] = size > 33 ? 0x04 : 0x02;
      }
      EXPECT_FALSE(Cryptography::ECDSA::verifyPublicKeyValid(pubkey))
         << "pubkey size " << size;
   }

   //a valid key with a trailing byte
   BinaryData longKey(uncompPointPub1.getPtr(), uncompPointPub1.getSize());
   longKey.append(0x00);
   EXPECT_FALSE(Cryptography::ECDSA::verifyPublicKeyValid(longKey));
}

// verifyData made the same copy of the key it was given.
////////////////////////////////////////////////////////////////////////////////
TEST_F(TestCryptoECDSA, VerifyData_WrongSizePubKey)
{
   SecureBinaryData privKey{READHEX(
      "1111111111111111111111111111111111111111111111111111111111111111")};
   auto pubKey = Cryptography::ECDSA::computePublicKey(
      privKey.getRef(), true);
   BinaryData msg = READHEX("0102030405060708");
   BinaryData sig = Cryptography::ECDSA::signData(msg, privKey);
   EXPECT_TRUE(Cryptography::ECDSA::verifyData(msg, sig, pubKey));

   for (size_t size : {200, 72, 66, 34, 32, 0}) {
      BinaryData pubkey(pubKey.getPtr(), std::min(size, pubKey.getSize()));
      while (pubkey.getSize() < size) {
         pubkey.append(0x41);
      }
      EXPECT_FALSE(Cryptography::ECDSA::verifyData(msg, sig, pubkey))
         << "pubkey size " << size;
   }
}

// The same through the script interpreter: a tx spending an output whose
// script hands a 100 byte "pubkey" to OP_CHECKSIG or OP_CHECKMULTISIG.
////////////////////////////////////////////////////////////////////////////////
TEST_F(TestCryptoECDSA, VerifyPubKeyValidity_FromScript)
{
   auto prevHash = READHEX(
      "2222222222222222222222222222222222222222222222222222222222222222");
   std::string bigPubKeyPush = "4c64" "04";
   for (unsigned i = 0; i < 99; i++) {
      bigPubKeyPush += "41";
   }
   //a 66 byte push that passes for a signature with SIGHASH_ALL
   std::string sigPush = "42";
   for (unsigned i = 0; i < 65; i++) {
      sigPush += "30";
   }
   sigPush += "01";

   auto verify = [&prevHash](const BinaryData& utxoScript,
      const BinaryData& scriptSig)->bool
   {
      BinaryWriter rawTx;
      rawTx.put_uint32_t(1);
      rawTx.put_var_int(1);
      rawTx.put_BinaryData(prevHash);
      rawTx.put_uint32_t(0);
      rawTx.put_var_int(scriptSig.getSize());
      rawTx.put_BinaryData(scriptSig);
      rawTx.put_uint32_t(UINT32_MAX);
      auto outputScript = READHEX(
         "00145555555555555555555555555555555555555555");
      rawTx.put_var_int(1);
      rawTx.put_uint64_t(1000);
      rawTx.put_var_int(outputScript.getSize());
      rawTx.put_BinaryData(outputScript);
      rawTx.put_uint32_t(0);

      std::map<BinaryData, std::map<unsigned, UTXO>> utxoMap;
      utxoMap[prevHash][0] = UTXO(100000, 0, 0, 0, prevHash, utxoScript);
      return Signing::Signer::verify(
         rawTx.getData(), utxoMap, 0, true).isValid();
   };

   //<sig> | <100 byte pubkey> OP_CHECKSIG
   EXPECT_FALSE(verify(READHEX(bigPubKeyPush + "ac"), READHEX(sigPush)));

   //OP_0 | OP_1 <100 byte pubkey> OP_1 OP_CHECKMULTISIG
   EXPECT_FALSE(verify(READHEX("51" + bigPubKeyPush + "51ae"), READHEX("00")));
}

////////////////////////////////////////////////////////////////////////////////
////////////////////////////////////////////////////////////////////////////////
////////////////////////////////////////////////////////////////////////////////
#if 0
class TestTxHashFilters : public ::testing::Test
{
protected:
   void SetUp() override
   {
      homedir_ = std::filesystem::path("./fakehomedir");
      FileUtils::removeDirectory(homedir_);
      std::filesystem::create_directory(homedir_);
      std::filesystem::create_directory(homedir_ / "databases");

      Armory::Config::parseArgs({
         "--datadir=./fakehomedir",
         "--offline" },
         Armory::Config::ProcessType::DB);

      iface_ = new LMDBBlockDatabase({});
   }

   void TearDown() override
   {
      iface_->closeDatabases();
      delete iface_;
      iface_ = NULL;

      FileUtils::removeDirectory(homedir_);
      Armory::Config::reset();

      CLEANUP_ALL_TIMERS();
   }

   bool standardOpenDBs()
   {
      iface_->openDatabases();
      return iface_->databasesAreOpen();
   }

   LMDBBlockDatabase* iface_;
   std::filesystem::path homedir_;
};

////////////////////////////////////////////////////////////////////////////////
TEST_F(TestTxHashFilters, SerializeWriter)
{
   unsigned bucketCount = 10;
   unsigned hashCount = 10;
   ASSERT_TRUE(standardOpenDBs());

   map<uint32_t, list<BinaryData>> hashMap;

   {
      //build the pool
      TxFilterPoolWriter pool;
      map<uint32_t, BlockHashVector> bucketMap;
      for (unsigned i=0; i<bucketCount; i++) {
         BlockHashVector bucket(i);
         auto insertIt = hashMap.emplace(i, list<BinaryData>{});
         auto& hashList = insertIt.first->second;
         for (unsigned y=0; y<hashCount; y++) {
            auto hash = Cryptography::PRNG::fortuna.generateRandom(32);
            bucket.update(hash);
            hashList.emplace_back(hash);
         }

         bucketMap.emplace(i, move(bucket));
      }
      pool.update(bucketMap);

      //write the pool
      iface_->putFilterPoolForFileNum(0, pool);
   }

   {
      //read the pool
      TxFilterPoolWriter pool(iface_->getFilterPoolDataRef(0));

      //append the pool
      map<uint32_t, BlockHashVector> bucketMap;
      for (unsigned i=bucketCount; i<bucketCount*2; i++) {
         BlockHashVector bucket(i);
         auto insertIt = hashMap.emplace(i, list<BinaryData>{});
         auto& hashList = insertIt.first->second;
         for (unsigned y=0; y<hashCount; y++) {
            auto hash = Cryptography::PRNG::fortuna.generateRandom(32);
            bucket.update(hash);
            hashList.emplace_back(hash);
         }

         bucketMap.emplace(i, move(bucket));
      }

      pool.update(bucketMap);

      //write the pool again
      iface_->putFilterPoolForFileNum(0, pool);
   }

   //reconstruct serialized pool locally
   BinaryWriter bw;
   bw.put_uint32_t(bucketCount*2);

   for (const auto& it : hashMap) {
      auto size = 12 + it.second.size() * 4;
      bw.put_uint32_t(size);
      bw.put_uint32_t(it.first);
      bw.put_uint32_t(it.second.size());

      for (const auto& hash : it.second) {
         uint32_t shortHand;
         memcpy(&shortHand, hash.getPtr(), 4);
         bw.put_uint32_t(shortHand);
      }
   }

   //checked serialized data matches data on disk
   const auto& serData = bw.getData();
   auto poolDataRef = iface_->getFilterPoolDataRef(0);
   EXPECT_EQ(poolDataRef, serData.getRef());
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(TestTxHashFilters, DISABLED_FilterALot)
{
   ASSERT_TRUE(standardOpenDBs());

   auto start = chrono::system_clock::now();
   unsigned poolSize = 100;
   unsigned bucketCount = 10000;
   unsigned poolCount = bucketCount / poolSize;
   unsigned hashCount = 30000;
   unsigned hashPerBlock = 1000;
   unsigned hashesPerBucket = hashCount/bucketCount;

   //create 30MIL hashes in 10000 buckets of 3000 hashes each,
   //save in pools on disk
   map<BinaryData, pair<uint32_t, uint32_t>> hashes;
   map<BinaryData, pair<uint32_t, uint32_t>> hashes5k;
   map<BinaryData, pair<uint32_t, uint32_t>> hashes1k;
   map<BinaryData, pair<uint32_t, uint32_t>> hashes100;

   auto counter = make_shared<atomic<uint32_t>>();
   counter->store(0, memory_order_relaxed);

   //worker lambda
   auto createHashes = [this, &poolCount, &hashesPerBucket,
      &poolSize, &hashPerBlock, counter]()->
      map<BinaryData, pair<uint32_t, uint32_t>>
   {
      map<uint32_t, TxFilterPoolWriter> pools;
      map<BinaryData, pair<uint32_t, uint32_t>> hashes;

      while (true) {
         auto poolId = counter->fetch_add(1, memory_order_relaxed);
         if (poolId >= poolCount) {
            break;
         }

         map<unsigned, BlockHashVector> filters;
         for (unsigned i=0; i<poolSize; i++) {
            map<BinaryData, pair<uint32_t, uint32_t>> localHashes;
            uint32_t bucketId = poolId * poolSize + i;

            BlockHashVector bucket(bucketId);
            bucket.reserve(hashPerBlock);
            for (unsigned y=0; y<hashPerBlock; y++) {
               auto hash = Cryptography::PRNG::fortuna.generateRandom(32);
               bucket.update(hash);

               if (hash.getPtr()[y%32] < 10 &&
                  localHashes.size() < hashesPerBucket) {
                  localHashes.emplace(hash, make_pair(bucketId, y));
               }
            }

            filters.emplace(bucketId, move(bucket));
            hashes.insert(localHashes.begin(), localHashes.end());
         }
         
         TxFilterPoolWriter filterPool;
         filterPool.update(filters);
         EXPECT_TRUE(filterPool.isValid());

         pools.emplace(poolId, move(filterPool));
      }

      //write pools to disk
      auto tx = iface_->beginTransaction(DB_SELECT::TXFILTERS, LMDB::Mode::ReadWrite);
      for (const auto& pool : pools) {
         iface_->putFilterPoolForFileNum(pool.first, pool.second);
      }
      return hashes;
   };

   {
      auto mutexPtr = make_shared<mutex>();
      auto worker = [&createHashes, &hashes, mutexPtr]()
      {
         auto poolHashes = createHashes();

         auto lock = unique_lock<mutex>(*mutexPtr);
         hashes.insert(poolHashes.begin(), poolHashes.end());
      };

      //start the worker threads
      vector<thread> threads;
      for (unsigned i=1; i<thread::hardware_concurrency()/2; i++) {
         threads.emplace_back(thread(worker));
      }
      worker();

      //join on them
      for (auto& thr : threads) {
         thr.join();
      }
   }

   //setup the hash maps
   for (const auto& hash : hashes)
   {
      if (hashes100.size() < 100) {
         hashes100.insert(hash);
      }

      if (hashes1k.size() < 1000) {
         hashes1k.insert(hash);
      }

      if (hashes5k.size() == 5000) {
         break;
      }
      hashes5k.insert(hash);
   }

   EXPECT_EQ(hashes.size(), hashCount);
   EXPECT_EQ(hashes5k.size(), 5000u);
   EXPECT_EQ(hashes1k.size(), 1000u);
   EXPECT_EQ(hashes100.size(), 100u);

   auto stop = chrono::system_clock::now();
   auto duration = chrono::duration_cast<chrono::milliseconds>(stop - start);
   std::cout << "--- setup in " << duration.count() << " ms ---" << std::endl;
   std::cout << "--- running with " << hashes.size() << " hashes" << std::endl;

   //search vector
   auto searchPoolVec = [](const TxFilterPoolReader& pool,
      const map<BinaryData, pair<uint32_t, uint32_t>>& hashes)
      ->set<BinaryDataRef>
   {
      set<BinaryDataRef> hits;
      for (const auto& hashIt : hashes) {
         auto result = pool.compare(hashIt.first);
         auto resultIt = result.find(hashIt.second.first);
         if (resultIt != result.end()) {
            auto txidIt = resultIt->second.find(hashIt.second.second);
            if (txidIt != resultIt->second.end()) {
               hits.emplace(hashIt.first.getRef());
               continue;
            }
         }
      }

      return hits;
   };

   //search map
   auto searchPoolMap = [](const TxFilterPoolReader& pool,
      const map<BinaryData, pair<uint32_t, uint32_t>>& hashes)
      ->set<BinaryDataRef>
   {
      set<BinaryDataRef> hits;
      for (const auto& hashIt : hashes) {
         auto result = pool.compare(hashIt.first);
         auto resultIt = result.find(hashIt.second.first);
         if (resultIt != result.end()) {
            auto txidIt = resultIt->second.find(hashIt.second.second);
            if (txidIt != resultIt->second.end()) {
               hits.emplace(hashIt.first.getRef());
               continue;
            }
         }
      }

      return hits;
   };

   //load pools as vectors & search
   {
      std::cout << std::endl;
      start = chrono::system_clock::now();
      map<unsigned, TxFilterPoolReader> vectorPools;
      for (unsigned i=0; i<poolCount; i++) {
         TxFilterPoolReader pool(iface_->getFilterPoolDataRef(i),
            TxFilterPoolMode::Bucket_Vector);

         vectorPools.emplace(i, move(pool));
      }

      stop = chrono::system_clock::now();
      duration = chrono::duration_cast<chrono::milliseconds>(stop - start);
      std::cout << "1. loaded bucket vector in " << duration.count() << " ms" << std::endl;

      //search
      auto search = [&searchPoolVec, &vectorPools](
         const map<BinaryData, pair<uint32_t, uint32_t>>& hashes)
      {
         auto start = chrono::system_clock::now();
         set<BinaryDataRef> foundHashes;
         for (const auto& pool : vectorPools) {
            auto hits = searchPoolVec(pool.second, hashes);
            foundHashes.insert(hits.begin(), hits.end());
         }
         EXPECT_EQ(foundHashes.size(), hashes.size());

         auto stop = chrono::system_clock::now();
         auto duration = chrono::duration_cast<chrono::milliseconds>(stop - start);
         std::cout << "1. filtered vector (" << hashes.size() << ") in " <<
            duration.count() << " ms" << std::endl;
      };

      //search(hashes);
      //search(hashes5k);
      search(hashes1k);
      search(hashes100);
   }

   //load pools as maps (mode 1) & search
   {
      std::cout << std::endl;
      start = chrono::system_clock::now();
      map<unsigned, TxFilterPoolReader> mapPools;
      for (unsigned i=0; i<poolCount; i++) {
         TxFilterPoolReader pool(iface_->getFilterPoolDataRef(i),
            TxFilterPoolMode::Bucket_Map);

         mapPools.emplace(i, move(pool));
      }

      stop = chrono::system_clock::now();
      duration = chrono::duration_cast<chrono::milliseconds>(stop - start);
      std::cout << "2. loaded bucket maps in " << duration.count() << " ms" << std::endl;

      //search the pool map
      auto search = [&searchPoolMap, &mapPools](
         const map<BinaryData, pair<uint32_t, uint32_t>>& hashes)
      {
         auto start = chrono::system_clock::now();

         set<BinaryDataRef> foundHashes;
         for (const auto& pool : mapPools) {
            auto hits = searchPoolMap(pool.second, hashes);
            foundHashes.insert(hits.begin(), hits.end());
         }
         EXPECT_EQ(foundHashes.size(), hashes.size());

         auto stop = chrono::system_clock::now();
         auto duration = chrono::duration_cast<chrono::milliseconds>(stop - start);
         std::cout << "2. filtered map (" << hashes.size() << ") in " <<
            duration.count() << " ms" << std::endl;
      };

      search(hashes);
      search(hashes5k);
      search(hashes1k);
      search(hashes100);
   }

   //load pools as maps (mode 2) & search
   {
      std::cout << std::endl;
      start = chrono::system_clock::now();
      map<unsigned, TxFilterPoolReader> mapPools;
      for (unsigned i=0; i<poolCount; i++) {
         TxFilterPoolReader pool(iface_->getFilterPoolDataRef(i),
            TxFilterPoolMode::Pool_Map);

         mapPools.emplace(i, move(pool));
      }

      stop = chrono::system_clock::now();
      duration = chrono::duration_cast<chrono::milliseconds>(stop - start);
      std::cout << "3. loaded pool maps in " << duration.count() << " ms" << std::endl;

      //search the pool map
      auto search = [&searchPoolMap, &mapPools](
         const map<BinaryData, pair<uint32_t, uint32_t>>& hashes)
      {
         auto start = chrono::system_clock::now();

         set<BinaryDataRef> foundHashes;
         for (const auto& pool : mapPools) {
            auto hits = searchPoolMap(pool.second, hashes);
            foundHashes.insert(hits.begin(), hits.end());
         }
         EXPECT_EQ(foundHashes.size(), hashes.size());

         auto stop = chrono::system_clock::now();
         auto duration = chrono::duration_cast<chrono::milliseconds>(stop - start);
         std::cout << "3. filtered map (" << hashes.size() << ") in " <<
            duration.count() << " ms" << std::endl;
      };

      search(hashes);
      search(hashes5k);
      search(hashes1k);
      search(hashes100);
   }

   //search via multithreaded func
   {
      auto search = [this, &poolCount](
         const map<BinaryData, pair<uint32_t, uint32_t>>& hashes,
         TxFilterPoolMode mode)
      {
         auto start = chrono::system_clock::now();

         set<BinaryData> hashSet;
         for (const auto& hash : hashes) {
            hashSet.emplace(hash.first);
         }

         auto fetchFunc = [this](uint32_t fileID)->BinaryDataRef
         {
            return this->iface_->getFilterPoolDataRef(fileID);
         };
         auto filterResult = TxFilterPoolReader::scanHashes(
            poolCount, fetchFunc, hashSet, mode);

         auto hashesCopy = hashes;
         auto hashIt = hashesCopy.begin();
         while (hashIt != hashesCopy.end()) {
            bool found = false;
            for (const auto& resultIt : filterResult) {
               auto filterIter = resultIt.second.find(hashIt->first);
               if (filterIter == resultIt.second.end()) {
                  continue;
               }

               auto blockIter = filterIter->filterHits_.find(hashIt->second.first);
               if (blockIter == filterIter->filterHits_.end()) {
                  continue;
               }

               auto txIter = blockIter->second.find(hashIt->second.second);
               if (txIter != blockIter->second.end()) {
                  found = true;
                  break;
               }
            }

            if (found) {
               hashesCopy.erase(hashIt++);
               continue;
            }
            ++hashIt;
         }

         EXPECT_TRUE(hashesCopy.empty());

         auto stop = chrono::system_clock::now();
         auto duration = chrono::duration_cast<chrono::milliseconds>(stop - start);
         std::cout << ". filtered map (" << hashes.size() <<
            ", " << (int)mode << ") in " <<
            duration.count() << " ms" << std::endl;
      };

      std::cout << std::endl;
      search(hashes1k, TxFilterPoolMode::Bucket_Vector);
      search(hashes100, TxFilterPoolMode::Bucket_Vector);

      std::cout << std::endl;
      search(hashes, TxFilterPoolMode::Bucket_Map);
      search(hashes5k, TxFilterPoolMode::Bucket_Map);
      search(hashes1k, TxFilterPoolMode::Bucket_Map);
      search(hashes100, TxFilterPoolMode::Bucket_Map);

      std::cout << std::endl;
      search(hashes, TxFilterPoolMode::Pool_Map);
      search(hashes5k, TxFilterPoolMode::Pool_Map);
      search(hashes1k, TxFilterPoolMode::Pool_Map);
      search(hashes100, TxFilterPoolMode::Pool_Map);

      std::cout << std::endl;
      search(hashes, TxFilterPoolMode::Auto);
      search(hashes5k, TxFilterPoolMode::Auto);
      search(hashes1k, TxFilterPoolMode::Auto);
      search(hashes100, TxFilterPoolMode::Auto);
   }
}
#endif

////////////////////////////////////////////////////////////////////////////////
class KdfTests : public ::testing::Test
{
protected:
   void SetUp() override
   {}
};

namespace {
   //salt of the known answer vectors: 0x00..0x1f
   SecureBinaryData katSalt()
   {
      SecureBinaryData salt(32);
      for (unsigned i=0; i<32; i++) {
         salt.getPtr()[i] = (uint8_t)i;
      }
      return salt;
   }
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(KdfTests, Romix_KnownAnswer)
{
   /*
   Vectors computed by an independent implementation of KdfRomix (python
   hashlib), salt 0x00..0x1f, key "0123456789AB". The output depends on
   every lookup, so this proves the whole table is built and walked, and
   that iterations chain. Like KdfRomix, the vectors read the lookup index
   as a little-endian uint32.
   */
   auto key = SecureBinaryData::fromString("0123456789AB");
   auto salt = katSalt();

   EXPECT_EQ(Wallets::Encryption::KeyDerivationFunction_Romix(
      1, 1024, salt).deriveKey(key).toHexStr(),
      "7eb513cb5451770e1da8b40b2785ad085920b8a3455ba59d44521700edf7c7e1");
   EXPECT_EQ(Wallets::Encryption::KeyDerivationFunction_Romix(
      2, 1024 * 1024, salt).deriveKey(key).toHexStr(),
      "cd9c785dc9c6617b3cf6bd73e59c98d1e1bda9373fb14398a80cc0632d839c67");
   EXPECT_EQ(Wallets::Encryption::KeyDerivationFunction_Romix(
      1, 8 * 1024 * 1024, salt).deriveKey(key).toHexStr(),
      "d320f66e4300802b0904cffb67404edfa073ec5d8f7123086c4adc05772a5eac");
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(KdfTests, Romix_SequenceCount)
{
   /*
   The lookup table is made of 64-byte slots: a memory size that isn't a
   multiple of 64 runs on the slots it holds, as the multiple below it
   would. Sizes out of bounds are refused before anything is allocated.
   */
   using namespace Wallets::Encryption;
   auto key = SecureBinaryData::fromString("0123456789AB");
   auto salt = katSalt();

   auto derive = [&key, &salt](uint32_t mem)->std::string
   {
      return KdfRomix::deriveKey({mem, 1, salt}, key).toHexStr();
   };
   EXPECT_EQ(derive(1025),
      "7eb513cb5451770e1da8b40b2785ad085920b8a3455ba59d44521700edf7c7e1");
   EXPECT_EQ(derive(1087), derive(1024));
   EXPECT_EQ(derive(1024 * 1024 + 32), derive(1024 * 1024));
   EXPECT_NE(derive(1088), derive(1024));

   //from 1 kB to 2048 MB, the most Armory 1.35 let users pick
   EXPECT_EQ(KdfRomix::getSequenceCount(1024), 16U);
   EXPECT_EQ(KdfRomix::getSequenceCount(512 * 1024 * 1024), 8388608U);
   EXPECT_EQ(KdfRomix::getSequenceCount(KDF_MAX_DERIVE_MEMORY_B), 33554432U);
   EXPECT_THROW(KdfRomix::getSequenceCount(1023), std::runtime_error);
   EXPECT_THROW(KdfRomix::getSequenceCount(KDF_MAX_DERIVE_MEMORY_B + 64),
      std::runtime_error);
   EXPECT_THROW(KdfRomix::getSequenceCount(UINT32_MAX), std::runtime_error);
   EXPECT_THROW(KdfRomix::deriveKey({UINT32_MAX, 1, salt}, key),
      std::runtime_error);

   //oneIter refuses a table smaller than its slots
   SecureBinaryData table;
   table.resize(1024);
   EXPECT_THROW(KdfRomix::oneIter(key, 17, salt, table), std::runtime_error);

   //a kdf entry with such a size still loads (with a warning in the log)
   KeyDerivationFunction_Romix odd(1, 1025, salt);
   auto loaded = KeyDerivationFunction::deserialize(odd.serialize());
   ASSERT_NE(loaded, nullptr);
   EXPECT_TRUE(loaded->isSame(&odd));
   EXPECT_EQ(loaded->deriveKey(key).toHexStr(), derive(1024));
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(KdfTests, Romix_TargetTime)
{
   const auto keyToDerive = SecureBinaryData::fromString("0123456789AB");

   //0 iterations Romix params is an infraction
   EXPECT_THROW(Wallets::Encryption::KdfRomix::deriveKey(
      { 1024, 0, Cryptography::PRNG::fortuna.generateRandom(32) }, keyToDerive),
      std::runtime_error);

   //memReq < DEFAULT_KDF_START_MEMORY_B is an infraction
   EXPECT_THROW(Wallets::Encryption::KdfRomix::deriveKey(
      { 1023, 10, Cryptography::PRNG::fortuna.generateRandom(32) }, keyToDerive),
      std::runtime_error);

   //create a KDF object
   auto targetUnlock = 2000ms;
   Wallets::Encryption::KeyDerivationFunction_Romix kdfRom(targetUnlock, 0);
   EXPECT_GE(kdfRom.memTarget(), 8092);

   //derive key with it, check it meets the 2sec target
   auto derivedKey = TestUtils::checkKdfTarget(
      kdfRom, targetUnlock, keyToDerive);
   kdfRom.prettyPrint();

   //deser kdf object into a copy, check it load correctly
   auto serializedKdf = kdfRom.serialize();
   auto kdfCopy = Wallets::Encryption::KeyDerivationFunction::deserialize(serializedKdf);
   auto kdfRom2 = dynamic_pointer_cast<Wallets::Encryption::KeyDerivationFunction_Romix>(
      kdfCopy);
   ASSERT_NE(kdfRom2, nullptr);
   EXPECT_TRUE(kdfRom.isSame(kdfRom2.get()));

   //the copy has the same iterations, memory and salt (isSame), so it
   //derives the same key at the same cost: no need to time it again
   kdfRom2->prettyPrint();

   //create kdf with same params but its own salt
   Wallets::Encryption::KeyDerivationFunction_Romix kdfRom3(
      kdfRom.iterations(),
      kdfRom.memTarget(),
      Cryptography::PRNG::generateRandomStrong(32)
   );

   //derive key with 3rd kdf: same cost by construction, but the salt
   //has to change the key
   {
      auto derivedKey3 = kdfRom3.deriveKey(keyToDerive);
      EXPECT_NE(derivedKey3, keyToDerive);
      EXPECT_NE(derivedKey3, derivedKey);
   }
   kdfRom3.prettyPrint();
}

////////
TEST_F(KdfTests, Romix_TargetMemory)
{
   //128MB target, no time target: a single pass over 128MB
   Wallets::Encryption::KeyDerivationFunction_Romix kdfRom(0ms, 128);
   EXPECT_EQ(kdfRom.memTarget(), 128 * 1024 * 1024);
   EXPECT_EQ(kdfRom.iterations(), 1U);

   //no time target to hold it to: prove the whole 128MB table is used with
   //a known answer for these params (see Romix_KnownAnswer)
   auto keyToDerive = SecureBinaryData::fromString("0123456789AB");
   {
      Wallets::Encryption::KeyDerivationFunction_Romix kat(
         1, 128 * 1024 * 1024, katSalt());
      EXPECT_TRUE(kdfRom.isSimilar(&kat));
      EXPECT_EQ(kat.deriveKey(keyToDerive).toHexStr(),
         "5ce28a39168e7ac075a8222f73fa9b4d1db6a8d1a201ee7a89d04d1bde772d19");
   }

   //4MB target and 2000ms target
   Wallets::Encryption::KeyDerivationFunction_Romix kdfRom2(2000ms, 4);
   EXPECT_GE(kdfRom2.memTarget(), 4 * 1024 * 1024);
   {
      SCOPED_TRACE("4MB floor");
      TestUtils::checkKdfTarget(kdfRom2, 2000ms, keyToDerive);
   }

   //16MB target and 2000ms target
   Wallets::Encryption::KeyDerivationFunction_Romix kdfRom3(2000ms, 16);
   EXPECT_GE(kdfRom3.memTarget(), 16 * 1024 * 1024);
   {
      SCOPED_TRACE("16MB floor");
      TestUtils::checkKdfTarget(kdfRom3, 2000ms, keyToDerive);
   }

   //512MB target, no time target: capped at 256MB, a single pass
   Wallets::Encryption::KeyDerivationFunction_Romix kdfRom4(0ms, 512);
   EXPECT_EQ(kdfRom4.memTarget(), 256 * 1024 * 1024);
   EXPECT_EQ(kdfRom4.iterations(), 1U);

   {
      Wallets::Encryption::KeyDerivationFunction_Romix kat(
         1, 256 * 1024 * 1024, katSalt());
      EXPECT_TRUE(kdfRom4.isSimilar(&kat));
      EXPECT_EQ(kat.deriveKey(keyToDerive).toHexStr(),
         "f38ca1c7230be0e0ae39f30ad6235abf291956bc48f828127681bf3e40ae8834");
   }
}

////////////////////////////////////////////////////////////////////////////////
////////////////////////////////////////////////////////////////////////////////
////////////////////////////////////////////////////////////////////////////////
class TestPeerKey : public ::testing::Test
{
protected:
   void SetUp() override
   {}

   void TearDown() override
   {}
};

TEST_F(TestPeerKey, HumanReadable)
{
   using namespace NetworkPeers;

   auto key1 = Cryptography::ECDSA::createNewPrivateKey();
   auto key2 = Cryptography::ECDSA::createNewPrivateKey();
   auto key3 = Cryptography::ECDSA::createNewPrivateKey();

   auto pubkey1 = Cryptography::ECDSA::computePublicKey(key1, true);
   auto pubkey2 = Cryptography::ECDSA::computePublicKey(key2, true);
   auto pubkey3 = Cryptography::ECDSA::computePublicKey(key3, true);

   auto peer1 = PeerKey{pubkey1, PeerType::ServerOneWay};
   auto peer2 = PeerKey{pubkey2, PeerType::ServerTwoWay};
   auto peer3 = PeerKey{pubkey3, PeerType::Client};

   //convert
   auto str1 = peer1.toHumanReadable();
   auto str2 = peer2.toHumanReadable();
   auto str3 = peer3.toHumanReadable();

   ASSERT_EQ(std::memcmp(str1.c_str(), "AR1", 3), 0);
   ASSERT_EQ(std::memcmp(str2.c_str(), "AR2", 3), 0);
   ASSERT_EQ(std::memcmp(str3.c_str(), "ARc", 3), 0);

   //revert
   auto readPeer1 = PeerKey::fromHumanReadable(str1);
   auto readPeer2 = PeerKey::fromHumanReadable(str2);
   auto readPeer3 = PeerKey::fromHumanReadable(str3);

   ASSERT_EQ(readPeer1.getKey(), pubkey1);
   ASSERT_EQ(readPeer1.isOneWay(), true);
   ASSERT_EQ(readPeer1.isServer(), true);

   ASSERT_EQ(readPeer2.getKey(), pubkey2);
   ASSERT_EQ(readPeer2.isOneWay(), false);
   ASSERT_EQ(readPeer2.isServer(), true);

   ASSERT_EQ(readPeer3.getKey(), pubkey3);
   ASSERT_EQ(readPeer3.isOneWay(), false);
   ASSERT_EQ(readPeer3.isServer(), false);
}

////////////////////////////////////////////////////////////////////////////////
////////////////////////////////////////////////////////////////////////////////
////////////////////////////////////////////////////////////////////////////////
class TestJSONCodec : public ::testing::Test
{
protected:
   void SetUp() override
   {}

   void TearDown() override
   {}
};

TEST_F(TestJSONCodec, decode)
{
   auto obj = JSON::decode("{\"jsonrpc\":\"2.0\",\"result\":{"
      "\"chain\":\"main\",\"blocks\":943234,\"headers\":943234,"
      "\"bestblockhash\":\"00000000000000000000fff7a765c9f1e6cf8f52dfec5cdc030f9fdd41a2247c\","
      "\"difficulty\":133793147307542.8,\"time\":1775056020,\"mediantime\":1775052890,"
      "\"verificationprogress\":0.9999998991042083,\"initialblockdownload\":false,"
      "\"chainwork\":\"00000000000000000000000000000000000000011c16a6ff9cfe6d501f727d84\","
      "\"size_on_disk\":832201426348,\"pruned\":false,\"warnings\":[]},\"id\":50}");

   //id
   auto idNum = std::dynamic_pointer_cast<JSON::Number>(
      obj.getValForKey("id"sv));
   ASSERT_NE(idNum, nullptr);
   EXPECT_EQ(idNum->val, 50);

   auto result = std::dynamic_pointer_cast<JSON::Object>(
      obj.getValForKey("result"sv));

   //pruned
   auto pruned = std::dynamic_pointer_cast<JSON::State>(
      result->getValForKey("pruned"sv));
   ASSERT_NE(pruned, nullptr);
   EXPECT_EQ(pruned->state, JSON::StateEnum::False);

   //ibd
   auto ibd = std::dynamic_pointer_cast<JSON::State>(
      result->getValForKey("initialblockdownload"sv));
   ASSERT_NE(ibd, nullptr);
   EXPECT_EQ(ibd->state, JSON::StateEnum::False);

   //chain
   auto chain = std::dynamic_pointer_cast<JSON::String>(
      result->getValForKey("chain"sv));
   ASSERT_NE(chain, nullptr);
   EXPECT_EQ(chain->val, "main");
}

TEST_F(TestJSONCodec, isResponseValid)
{
   //JSON-RPC 2.0 success: no "error" key
   auto ok20 = JSON::decode(
      "{\"jsonrpc\":\"2.0\",\"result\":\"00ff\",\"id\":7}");
   EXPECT_TRUE(ok20.isResponseValid(7));
   EXPECT_FALSE(ok20.isResponseValid(8));

   //JSON-RPC 1.0 success: "error": null
   auto ok10 = JSON::decode("{\"result\":\"00ff\",\"error\":null,\"id\":7}");
   EXPECT_TRUE(ok10.isResponseValid(7));

   //an error object is a failed request, in 2.0 (no "result" key) and in 1.0
   auto err20 = JSON::decode("{\"jsonrpc\":\"2.0\",\"error\":"
      "{\"code\":-26,\"message\":\"min relay fee not met\"},\"id\":7}");
   EXPECT_FALSE(err20.isResponseValid(7));

   auto err10 = JSON::decode("{\"result\":null,\"error\":"
      "{\"code\":-26,\"message\":\"min relay fee not met\"},\"id\":7}");
   EXPECT_FALSE(err10.isResponseValid(7));

   //anything but null in "error" is a failure too
   auto errStr = JSON::decode("{\"result\":null,\"error\":\"x\",\"id\":7}");
   EXPECT_FALSE(errStr.isResponseValid(7));
}

////////////////////////////////////////////////////////////////////////////////
#ifndef _WIN32 //the fake node below uses POSIX sockets
/*
A local HTTP server that answers requests the way Bitcoin Core does, so the
real RPC::Client can be tested without a node. Each request gets its own
connection, as RPC::Client opens one per call. The reply body is built from
the request's method and id.
*/
class FakeCoreRpc
{
public:
   using ReplyFn = std::function<std::pair<std::string, std::string>(
      const std::string&, int)>; //(method, id) -> (http status, body)

private:
   int listenFd_ = -1;
   uint16_t port_ = 0;
   std::atomic<bool> stop_{false};
   std::thread thr_;
   mutable std::mutex mu_;
   std::vector<std::string> methods_;

   void serve(int fd, const ReplyFn& reply)
   {
      //read the headers, then Content-Length bytes of body
      std::string data;
      char buf[4096];
      size_t bodyStart = std::string::npos;
      size_t bodyLen = 0;
      while (true) {
         auto n = ::recv(fd, buf, sizeof(buf), 0);
         if (n <= 0) {
            break;
         }
         data.append(buf, n);
         if (bodyStart == std::string::npos) {
            auto pos = data.find("\r\n\r\n");
            if (pos == std::string::npos) {
               continue;
            }
            bodyStart = pos + 4;
            auto clPos = data.find("Content-Length: ");
            if (clPos == std::string::npos || clPos > pos) {
               break;
            }
            bodyLen = std::stoul(data.substr(clPos + 16));
         }
         if (data.size() >= bodyStart + bodyLen) {
            break;
         }
      }

      int id = 0;
      std::string method;
      if (bodyStart != std::string::npos && data.size() >= bodyStart) {
         auto reqObj = JSON::decode(data.substr(bodyStart, bodyLen));
         auto idNum = std::dynamic_pointer_cast<JSON::Number>(
            reqObj.getValForKey("id"sv));
         if (idNum != nullptr) {
            id = (int)idNum->val;
         }
         auto methodStr = std::dynamic_pointer_cast<JSON::String>(
            reqObj.getValForKey("method"sv));
         if (methodStr != nullptr) {
            method = methodStr->val;
         }
      }
      {
         std::unique_lock<std::mutex> lock(mu_);
         methods_.push_back(method);
      }

      auto [status, body] = reply(method, id);
      auto msg = std::format(
         "HTTP/1.1 {}\r\nContent-Type: application/json\r\n"
         "Content-Length: {}\r\n\r\n{}",
         status, body.size(), body);
      ::send(fd, msg.data(), msg.size(), 0);
      ::close(fd);
   }

public:
   FakeCoreRpc(ReplyFn reply)
   {
      listenFd_ = ::socket(AF_INET, SOCK_STREAM, 0);
      sockaddr_in addr{};
      addr.sin_family = AF_INET;
      addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
      addr.sin_port = 0;
      if (listenFd_ < 0 ||
         ::bind(listenFd_, (sockaddr*)&addr, sizeof(addr)) != 0 ||
         ::listen(listenFd_, 8) != 0) {
         throw std::runtime_error("fake rpc: can't listen");
      }
      socklen_t len = sizeof(addr);
      ::getsockname(listenFd_, (sockaddr*)&addr, &len);
      port_ = ntohs(addr.sin_port);

      thr_ = std::thread([this, reply]() {
         while (!stop_.load()) {
            pollfd pfd{listenFd_, POLLIN, 0};
            if (::poll(&pfd, 1, 100) <= 0) {
               continue;
            }
            int fd = ::accept(listenFd_, nullptr, nullptr);
            if (fd < 0) {
               continue;
            }
            try {
               serve(fd, reply);
            } catch (const std::exception& e) {
               //a malformed request fails the test instead of the binary
               ADD_FAILURE() << "fake rpc: " << e.what();
               ::close(fd);
            }
         }
      });
   }

   ~FakeCoreRpc()
   {
      stop_.store(true);
      if (thr_.joinable()) {
         thr_.join();
      }
      if (listenFd_ >= 0) {
         ::close(listenFd_);
      }
   }

   uint16_t port() const { return port_; }
   std::vector<std::string> methods() const
   {
      std::unique_lock<std::mutex> lock(mu_);
      return methods_;
   }
};

static std::string coreError(int id, int code, const std::string& msg)
{
   return std::format("{{\"jsonrpc\":\"2.0\",\"error\":{{\"code\":{},"
      "\"message\":\"{}\"}},\"id\":{}}}", code, msg, id);
}

class RpcClientTests : public ::testing::Test
{
protected:
   std::filesystem::path homedir_{"./fakehomedir"};

   void SetUp() override
   {
      FileUtils::removeDirectory(homedir_);
      std::filesystem::create_directory(homedir_);
   }

   void TearDown() override
   {
      Config::reset();
      FileUtils::removeDirectory(homedir_);
   }

   std::unique_ptr<Node::Core::RPC::Client> clientFor(const FakeCoreRpc& core)
   {
      Config::reset();
      Config::parseArgs({
         "--datadir=./fakehomedir",
         "--offline",
         std::format("--satoshirpc-port={}", core.port())},
         Config::ProcessType::DB);
      return std::make_unique<Node::Core::RPC::Client>("user", "pass");
   }

   int broadcastThrough(const FakeCoreRpc& core, std::string& verbose)
   {
      auto client = clientFor(core);
      auto rawTx = READHEX("0100000000000000000000");
      return client->broadcastTx(rawTx.getRef(), verbose);
   }
};

TEST_F(RpcClientTests, BroadcastTx_Rejected)
{
   //Bitcoin Core 28+ replying to a JSON-RPC 2.0 request
   {
      FakeCoreRpc core{[](const std::string&, int id) {
         return std::make_pair(std::string{"200 OK"},
            coreError(id, -26, "min relay fee not met, 100 < 141"));
      }};
      std::string verbose;
      auto result = broadcastThrough(core, verbose);
      EXPECT_EQ(result, (int)ArmoryErrorCodes::ZcBroadcast_VerifyRejected);
      EXPECT_EQ(verbose, "min relay fee not met, 100 < 141");
      EXPECT_EQ(core.methods(), std::vector<std::string>{"sendrawtransaction"});
   }

   //older nodes reply in the JSON-RPC 1.0 shape, with an HTTP error status
   {
      FakeCoreRpc core{[](const std::string&, int id) {
         return std::make_pair(std::string{"500 Internal Server Error"},
            std::format("{{\"result\":null,\"error\":{{\"code\":-25,"
               "\"message\":\"bad-txns-inputs-missingorspent\"}},\"id\":{}}}",
               id));
      }};
      std::string verbose;
      auto result = broadcastThrough(core, verbose);
      EXPECT_EQ(result, (int)ArmoryErrorCodes::ZcBroadcast_Error);
      EXPECT_EQ(verbose, "bad-txns-inputs-missingorspent");
   }
}

TEST_F(RpcClientTests, BroadcastTx_Accepted)
{
   FakeCoreRpc core{[](const std::string&, int id) {
      return std::make_pair(std::string{"200 OK"},
         std::format("{{\"jsonrpc\":\"2.0\",\"result\":\"4a5e1e4baab89f3a"
            "32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b\",\"id\":{}}}",
            id));
   }};
   std::string verbose;
   auto result = broadcastThrough(core, verbose);
   EXPECT_EQ(result, (int)ArmoryErrorCodes::Success);
   EXPECT_TRUE(verbose.empty());
}

TEST_F(RpcClientTests, BroadcastTx_ErrorWithoutCodeOrMessage)
{
   //an error object missing its fields is reported, not dereferenced
   FakeCoreRpc core{[](const std::string&, int id) {
      return std::make_pair(std::string{"200 OK"}, std::format(
         "{{\"jsonrpc\":\"2.0\",\"error\":{{}},\"id\":{}}}", id));
   }};
   std::string verbose;
   auto result = broadcastThrough(core, verbose);
   EXPECT_EQ(result, (int)ArmoryErrorCodes::RPCFailure_JSON);
}

TEST_F(RpcClientTests, WaitOnChainSync_NodeStillLoading)
{
   /*
   While Bitcoin Core loads, every call gets error -28. testConnection has to
   say so, and waitOnChainSync has to keep waiting rather than give up.
   */
   FakeCoreRpc core{[](const std::string&, int id) {
      return std::make_pair(std::string{"200 OK"},
         coreError(id, -28, "Loading block index..."));
   }};
   auto client = clientFor(core);
   EXPECT_EQ(client->testConnection(), Node::RpcState::Error_28);

   //stop waiting once the node got a couple of retries
   auto stopThr = std::thread([&client, &core]() {
      auto deadline = std::chrono::steady_clock::now() + 30s;
      while (core.methods().size() < 3 &&
         std::chrono::steady_clock::now() < deadline) {
         std::this_thread::sleep_for(50ms);
      }
      client->disable();
   });
   EXPECT_NO_THROW(client->waitOnChainSync([](){}, true));
   stopThr.join();

   //only connection tests while the node loads, retried
   auto methods = core.methods();
   EXPECT_GE(methods.size(), 3U);
   for (const auto& method : methods) {
      EXPECT_EQ(method, "getblockcount");
   }
}

////////////////////////////////////////////////////////////////////////////////
TEST(ConfigTests, DefaultPaths_UnderHome)
{
   /*
   Without --datadir and --satoshi-datadir, the Armory datadir and the
   blocks folder are the platform's default folders under HOME
   */
   std::string home;
   auto homePtr = std::getenv("HOME");
   ASSERT_NE(homePtr, nullptr);
   home = homePtr;

   auto fakeHome = std::filesystem::absolute("./fakehome_defaultpaths");
   FileUtils::removeDirectory(fakeHome);
   std::filesystem::create_directory(fakeHome);
   setenv("HOME", fakeHome.string().c_str(), 1);

   Armory::Config::reset();
   Armory::Config::parseArgs({"--offline"},
      Armory::Config::ProcessType::DB);

#ifdef __APPLE__
   auto armoryDir = fakeHome / "Library/Application Support/Armory";
   auto blocksDir = fakeHome / "Library/Application Support/Bitcoin/blocks";
#else
   auto armoryDir = fakeHome / ".armory";
   auto blocksDir = fakeHome / ".bitcoin/blocks";
#endif
   EXPECT_EQ(Armory::Config::getDataDir(), armoryDir);
   EXPECT_TRUE(std::filesystem::is_directory(armoryDir));
   EXPECT_EQ(Armory::Config::Pathing::blkFilePath(), blocksDir);

   Armory::Config::reset();
   setenv("HOME", home.c_str(), 1);
   FileUtils::removeDirectory(fakeHome);
}
#endif

////////////////////////////////////////////////////////////////////////////////
class TypesTests : public ::testing::Test
{};

TEST_F(TypesTests, keys)
{
   auto invalidTxKey = Types::INVALID_TX_KEY;
   ASSERT_FALSE(Types::isTxKeyValid(invalidTxKey));
   ASSERT_FALSE(Types::isThisAZCKey(invalidTxKey));

   auto invalidTxIOKey = Types::INVALID_TXIO_KEY;
   ASSERT_FALSE(Types::isTxIOKeyValid(invalidTxIOKey));

   Types::BlockId blockId1 = 10;
   Types::BlockId blockId2 = 11;
   Types::TxId txId1 = 20;
   Types::TxId txId2 = 21;
   Types::TxIOId txIOId1 = 30;
   Types::TxIOId txIOId2 = 31;
   Types::ZcId zcId1 = 40;

   auto txKey = Types::constructTxKey(blockId1, txId1);
   ASSERT_TRUE(Types::isTxKeyValid(txKey));
   EXPECT_EQ(Types::getBlockIDFromTxKey(txKey), blockId1);
   EXPECT_EQ(Types::getTxIndexFromTxKey(txKey), txId1);
   EXPECT_FALSE(Types::isThisATxIOKey(txKey));
   EXPECT_FALSE(Types::isThisAZCKey(txKey));

   auto txIOKey = Types::constructTxIOKey(blockId1, txId1, txIOId1);
   ASSERT_TRUE(Types::isTxIOKeyValid(txIOKey));
   EXPECT_EQ(Types::getTxKeyFromTxIOKey(txIOKey), txKey);
   EXPECT_EQ(Types::getTxIOIndexFromTxIOKey(txIOKey), txIOId1);
   EXPECT_TRUE(Types::isThisATxIOKey(txIOKey));
   EXPECT_FALSE(Types::isThisAZCKey(txIOKey));

   auto txIOKey2 = Types::constructTxIOKeyFromTxKey(txKey, txIOId1);
   EXPECT_EQ(txIOKey, txIOKey2);

   auto txKey2 = Types::constructTxKey(blockId1, txId2);
   auto txKey3 = Types::constructTxKey(blockId2, txId1);
   EXPECT_LT(std::memcmp(&txKey, &txKey2, 8), 0);
   EXPECT_LT(std::memcmp(&txKey2, &txKey3, 8), 0);

   auto txIOKey3 = Types::constructTxIOKey(blockId1, txId1, txIOId2);
   auto txIOKey4 = Types::constructTxIOKeyFromTxKey(txKey2, txIOId1);
   EXPECT_LT(std::memcmp(&txIOKey, &txIOKey3, 8), 0);
   EXPECT_LT(std::memcmp(&txIOKey3, &txIOKey4, 8), 0);

   auto zcKey = Types::constructZCKey(zcId1);
   ASSERT_TRUE(Types::isTxKeyValid(zcKey));
   EXPECT_EQ(Types::getZcIdFromTxKey(zcKey), zcId1);
   EXPECT_TRUE(Types::isThisAZCKey(zcKey));
   EXPECT_FALSE(Types::isThisATxIOKey(zcKey));

   auto zcTxIOKey = Types::constructTxIOKeyFromTxKey(zcKey, txIOId1);
   EXPECT_TRUE(Types::isThisAZCKey(zcTxIOKey));
   EXPECT_TRUE(Types::isThisATxIOKey(zcTxIOKey));
   EXPECT_EQ(Types::getTxIOIndexFromTxIOKey(zcTxIOKey), txIOId1);
   EXPECT_EQ(Types::getZcIdFromTxKey(zcTxIOKey), zcId1);
   auto zctxkey = Types::getTxKeyFromTxIOKey(zcTxIOKey);
   EXPECT_EQ(zctxkey, zcKey);
   EXPECT_FALSE(Types::isThisATxIOKey(zctxkey));
   EXPECT_TRUE(Types::isThisAZCKey(zctxkey));
   EXPECT_EQ(Types::getZcIdFromTxKey(zctxkey), zcId1);

   Types::UnpooledId unpooledId1 = 50;
   auto unpooledKey = Types::constructUnpooledKey(unpooledId1);
   ASSERT_TRUE(Types::isTxKeyValid(unpooledKey));
   EXPECT_EQ(Types::getUnpooledIdFromTxKey(unpooledKey), unpooledId1);
   EXPECT_TRUE(Types::isThisAnUnpooledKey(unpooledKey));
   EXPECT_FALSE(Types::isThisAZCKey(unpooledKey));
   EXPECT_FALSE(Types::isThisATxIOKey(unpooledKey));
   EXPECT_FALSE(Types::isThisAnUnpooledKey(invalidTxKey));
   EXPECT_FALSE(Types::isThisAnUnpooledKey(txKey));
   EXPECT_FALSE(Types::isThisAnUnpooledKey(zcKey));
   EXPECT_FALSE(Types::isThisAnUnpooledKey(txIOKey));
   EXPECT_FALSE(Types::isThisAnUnpooledKey(zcTxIOKey));
   EXPECT_NE(unpooledKey, Types::constructZCKey(unpooledId1));

   //unpooled keys sort by id in byte order
   auto unpooledKey2 = Types::constructUnpooledKey(unpooledId1 + 1);
   auto unpooledKey3 = Types::constructUnpooledKey(0x01000000);
   EXPECT_LT(std::memcmp(&unpooledKey, &unpooledKey2, 8), 0);
   EXPECT_LT(std::memcmp(&unpooledKey2, &unpooledKey3, 8), 0);

   //the full id range stays valid and unpooled
   for (Types::UnpooledId id : {0U, 1U, 0xFFFFU, UINT32_MAX}) {
      auto key = Types::constructUnpooledKey(id);
      EXPECT_TRUE(Types::isTxKeyValid(key));
      EXPECT_TRUE(Types::isThisAnUnpooledKey(key));
      EXPECT_FALSE(Types::isThisAZCKey(key));
      EXPECT_EQ(Types::getUnpooledIdFromTxKey(key), id);
   }

   Types::ScrAddrId scrAddrId1 = 100;
   Types::ScrAddrId scrAddrId2 = 200;
   auto scrAddrKey1 = Types::constructScrAddrKey(scrAddrId1, blockId1);
   auto scrAddrKey2 = Types::constructScrAddrKey(scrAddrId2, blockId1);
   auto scrAddrKey3 = Types::constructScrAddrKey(scrAddrId2, blockId2);
   EXPECT_LT(std::memcmp(&scrAddrKey1, &scrAddrKey2, 8), 0);
   EXPECT_LT(std::memcmp(&scrAddrKey2, &scrAddrKey3, 8), 0);
   EXPECT_EQ(Types::getScrAddrIdFromScrAddrKey(scrAddrKey1), scrAddrId1);
   EXPECT_EQ(Types::getScrAddrIdFromScrAddrKey(scrAddrKey2), scrAddrId2);
   EXPECT_EQ(Types::getBlockIDFromScrAddrKey(scrAddrKey1), blockId1);
   EXPECT_EQ(Types::getBlockIDFromScrAddrKey(scrAddrKey3), blockId2);
}

#ifndef _WIN32
////////////////////////////////////////////////////////////////////////////////
TEST(FileUtilsTests, UserHomePath_NoHome)
{
   /*
   The default paths are built from HOME. Without it, or with it empty,
   getUserHomePath falls back on the user's home folder from the password
   database instead of building a path from a null pointer (or a relative
   one from an empty string)
   */
   std::string home;
   auto homePtr = std::getenv("HOME");
   ASSERT_NE(homePtr, nullptr);
   home = homePtr;

   auto pw = getpwuid(getuid());
   if (pw == nullptr || pw->pw_dir == nullptr) {
      GTEST_SKIP() << "no password database entry for this user";
   }
   std::filesystem::path pwHome{pw->pw_dir};
   ASSERT_TRUE(pwHome.is_absolute());

   //put HOME back whatever happens below
   struct RestoreHome {
      const std::string& value;
      ~RestoreHome() { setenv("HOME", value.c_str(), 1); }
   } restoreHome{home};

   unsetenv("HOME");
   EXPECT_EQ(FileUtils::getUserHomePath(), pwHome);

   setenv("HOME", "", 1);
   EXPECT_EQ(FileUtils::getUserHomePath(), pwHome);

   setenv("HOME", home.c_str(), 1);
   EXPECT_EQ(FileUtils::getUserHomePath(), std::filesystem::path{home});
}
#endif

////////////////////////////////////////////////////////////////////////////////
TEST(FileCopyTests, XorPartialChunk)
{
   /*
   FileCopy::xorMe works on whole 8-byte chunks. The file length is not a
   multiple of 8, so the last chunk is a partial one. ASan builds that
   annotate std::vector (libc++, or libstdc++ with _GLIBCXX_SANITIZE_VECTOR)
   abort here if the xor reaches past the vector's size().
   */
   std::filesystem::path dir{"./filecopytest"};
   FileUtils::removeDirectory(dir);
   FileUtils::createDirectory(dir);
   auto path = dir / "data.bin";

   std::vector<uint8_t> raw(21);
   for (size_t i = 0; i < raw.size(); i++) {
      raw[i] = uint8_t(i * 37 + 11);
   }
   {
      std::ofstream file{path, std::ios::out | std::ios::binary};
      file.write((const char*)raw.data(), raw.size());
   }

   //the key is aligned to the start of the file: file byte at position
   //pos is xored with key byte (pos % 8), whatever the copy's offset
   const uint64_t xorKey = 0x8877665544332211ULL;
   for (size_t offset : {0, 3, 8, 13, 20}) {
      FileUtils::FileCopy fileCopy{path, offset};
      ASSERT_TRUE(fileCopy.isValid());
      ASSERT_EQ(fileCopy.size(), raw.size() - offset);

      fileCopy.xorMe(xorKey);
      for (size_t i = 0; i < fileCopy.size(); i++) {
         auto pos = offset + i;
         uint8_t keyByte = (xorKey >> ((pos % 8) * 8)) & 0xFF;
         EXPECT_EQ(int(fileCopy.ptr()[i]), int(raw[pos] ^ keyByte))
            << "offset " << offset << ", byte " << i;
      }
   }

   FileUtils::removeDirectory(dir);
}

////////////////////////////////////////////////////////////////////////////////
TEST(ConfigTests, DefaultBlockPath_Regtest)
{
   std::filesystem::path datadir{"./fakehomedir_regtest"};
   FileUtils::removeDirectory(datadir);
   std::filesystem::create_directory(datadir);
   Armory::Config::reset();
   Armory::Config::parseArgs({
      "--datadir=./fakehomedir_regtest", "--regtest", "--offline"},
      Armory::Config::ProcessType::DB);

   //only the last two components: the rest is platform specific (#862)
   const auto& blkPath = Armory::Config::Pathing::blkFilePath();
   EXPECT_EQ(blkPath.filename(), "blocks");
   EXPECT_EQ(blkPath.parent_path().filename(), "regtest");

   Armory::Config::reset();
   FileUtils::removeDirectory(datadir);
}

////////////////////////////////////////////////////////////////////////////////
////////////////////////////////////////////////////////////////////////////////
////////////////////////////////////////////////////////////////////////////////
class WebSocketMessageTests : public ::testing::Test
{
protected:
   void SetUp() override
   {
      startupBIP151CTX();
      startupBIP150CTX(4);
   }

   //serialized packets start with LWS_PRE bytes of room for lws, which
   //are not sent over the wire
   static BinaryData toWire(const BinaryData& packet)
   {
      return packet.getSliceCopy(LWS_PRE, packet.getSize() - LWS_PRE);
   }

   /*
   packet header for fragments and segments:
     uint32_t size, uint32_t msg id, uint32_t packet id or count,
     uint8_t type, 3 bytes of padding
   */
   static BinaryData makePacket(uint32_t msgId, uint32_t idOrCount,
      ArmoryAEAD::BIP151_PayloadType type, const BinaryDataRef& body)
   {
      BinaryWriter bw;
      bw.put_uint32_t(body.getSize() + 12);
      bw.put_uint32_t(msgId);
      bw.put_uint32_t(idOrCount);
      bw.put_uint8_t((uint8_t)type);
      bw.put_uint8_t(0);
      bw.put_uint16_t(0);
      bw.put_BinaryDataRef(body);
      return bw.getData();
   }
};

////
TEST_F(WebSocketMessageTests, ReadPacketType_ShortPacket)
{
   //a packet needs 4 bytes of size and 1 byte of type to carry a type
   for (unsigned size=0; size<5; size++) {
      BinaryData packet(std::vector<uint8_t>(size, 0x65));
      EXPECT_EQ(Network::WebSocketMessagePartial::readPacketType(packet.getRef()),
         ArmoryAEAD::BIP151_PayloadType::Undefined) << "size: " << size;
   }

   //an aead packet without an id
   auto packet = TestUtils::zeroedBytes(5);
   packet.getPtr()[4] = (uint8_t)ArmoryAEAD::BIP151_PayloadType::Start;
   EXPECT_EQ(Network::WebSocketMessagePartial::readPacketType(packet.getRef()),
      ArmoryAEAD::BIP151_PayloadType::Start);
}

////
TEST_F(WebSocketMessageTests, ParsePacket_ShortPacket)
{
   for (unsigned size=0; size<5; size++) {
      //zeroed packets: a 4 bytes packet carries a valid size field
      auto packet = TestUtils::zeroedBytes(size);

      Network::WebSocketMessagePartial msg;
      EXPECT_FALSE(msg.parsePacket(packet)) << "size: " << size;
      EXPECT_FALSE(msg.isReady());
   }

   //an aead packet without an id still parses
   auto packet = TestUtils::zeroedBytes(5);
   uint32_t packetSize = 1;
   memcpy(packet.getPtr(), &packetSize, 4);
   packet.getPtr()[4] = (uint8_t)ArmoryAEAD::BIP151_PayloadType::Start;

   Network::WebSocketMessagePartial msg;
   EXPECT_TRUE(msg.parsePacket(packet));
   EXPECT_TRUE(msg.isReady());
   EXPECT_EQ(msg.getType(), ArmoryAEAD::BIP151_PayloadType::Start);
}

////
TEST_F(WebSocketMessageTests, ParsePacket_TypeMismatch)
{
   //an aead packet then a single packet on the same message
   auto aeadPacket = toWire(Network::WebSocketMessageCodec::serialize(
      TestUtils::zeroedBytes(32).getRef(), nullptr,
      ArmoryAEAD::BIP151_PayloadType::EncInit, 0)[0]);
   auto singlePacket = toWire(Network::WebSocketMessageCodec::serialize(
      TestUtils::zeroedBytes(32).getRef(), nullptr,
      ArmoryAEAD::BIP151_PayloadType::SinglePacket, 1)[0]);

   Network::WebSocketMessagePartial msg;
   ASSERT_TRUE(msg.parsePacket(aeadPacket));
   EXPECT_FALSE(msg.parsePacket(singlePacket));
}

////
TEST_F(WebSocketMessageTests, SegmentedMessage)
{
   //a capnp message spread over several segments
   std::string errStr(1000, 'a');
   capnp::MallocMessageBuilder message(16, capnp::AllocationStrategy::FIXED_SIZE);
   auto reply = message.initRoot<Codec::BDV::Reply>();
   reply.setError(errStr);
   auto segments = message.getSegmentsForOutput();
   ASSERT_GT(segments.size(), 1U);

   std::vector<BinaryData> packets;
   for (uint32_t i=0; i<segments.size(); i++) {
      BinaryDataRef body(
         (const uint8_t*)segments[i].begin(),
         segments[i].size() * sizeof(capnp::word));
      if (i == 0) {
         packets.emplace_back(makePacket(10, segments.size(),
            ArmoryAEAD::BIP151_PayloadType::FirstSegment, body));
      } else {
         packets.emplace_back(makePacket(10, i,
            ArmoryAEAD::BIP151_PayloadType::Segment, body));
      }
   }

   //segments can come in any order
   Network::WebSocketMessagePartial msg;
   for (auto iter = packets.rbegin(); iter != packets.rend(); ++iter) {
      EXPECT_FALSE(msg.isReady());
      ASSERT_TRUE(msg.parsePacket(*iter));
   }
   ASSERT_TRUE(msg.isReady());

   auto msgReader = msg.getReader();
   ASSERT_NE(msgReader, nullptr);
   auto capnReader = msgReader->getReader();
   auto readReply = capnReader->getRoot<Codec::BDV::Reply>();
   EXPECT_EQ(std::string(readReply.getError()), errStr);
}

////
TEST_F(WebSocketMessageTests, SegmentedMessage_IdOutOfRange)
{
   /*
   A message announcing 2 segments, carrying segment ids 0 and 5: the
   segment count matches the announced count, but the segmented reader
   would write segment 5 past the end of its 2 entries
   */
   auto body = TestUtils::zeroedBytes(8);
   Network::WebSocketMessagePartial msg;
   auto packet1 = makePacket(10, 2,
      ArmoryAEAD::BIP151_PayloadType::FirstSegment, body.getRef());
   auto packet2 = makePacket(10, 5,
      ArmoryAEAD::BIP151_PayloadType::Segment, body.getRef());
   ASSERT_TRUE(msg.parsePacket(packet1));
   ASSERT_TRUE(msg.parsePacket(packet2));

   ASSERT_FALSE(msg.isReady());
   EXPECT_EQ(msg.getReader(), nullptr);
}

////
TEST_F(WebSocketMessageTests, FragmentedMessage_IdOutOfRange)
{
   //same with fragments: 2 announced, ids 0 and 3
   auto body = TestUtils::zeroedBytes(8);
   Network::WebSocketMessagePartial msg;
   auto packet1 = makePacket(10, 2,
      ArmoryAEAD::BIP151_PayloadType::FragmentHeader, body.getRef());
   auto packet2 = makePacket(10, 3,
      ArmoryAEAD::BIP151_PayloadType::FragmentPacket, body.getRef());
   ASSERT_TRUE(msg.parsePacket(packet1));
   ASSERT_TRUE(msg.parsePacket(packet2));

   ASSERT_FALSE(msg.isReady());
   EXPECT_EQ(msg.getReader(), nullptr);
   EXPECT_TRUE(msg.cannotComplete());
}

////
TEST_F(WebSocketMessageTests, CannotComplete)
{
   auto body = TestUtils::zeroedBytes(8);
   using PT = ArmoryAEAD::BIP151_PayloadType;
   auto parse = [](Network::WebSocketMessagePartial& msg, BinaryData packet) {
      return msg.parsePacket(packet);
   };

   //a well formed message can always complete
   {
      Network::WebSocketMessagePartial msg;
      ASSERT_TRUE(parse(msg, makePacket(10, 2, PT::FragmentHeader, body.getRef())));
      EXPECT_FALSE(msg.cannotComplete());
      ASSERT_TRUE(parse(msg, makePacket(10, 1, PT::FragmentPacket, body.getRef())));
      EXPECT_TRUE(msg.isReady());
      EXPECT_FALSE(msg.cannotComplete());
   }

   //a count of 0, and counts past what 16 bit ids can reach
   for (uint32_t count : {0U, (uint32_t)UINT16_MAX + 2, UINT32_MAX}) {
      Network::WebSocketMessagePartial msg;
      ASSERT_TRUE(parse(msg, makePacket(10, count, PT::FirstSegment, body.getRef())));
      EXPECT_TRUE(msg.cannotComplete()) << "count: " << count;
   }

   //a segment past the count, sent before the first segment: it can't be
   //told until the count is known
   {
      Network::WebSocketMessagePartial msg;
      ASSERT_TRUE(parse(msg, makePacket(10, 5, PT::Segment, body.getRef())));
      EXPECT_FALSE(msg.cannotComplete());
      ASSERT_TRUE(parse(msg, makePacket(10, 2, PT::FirstSegment, body.getRef())));
      EXPECT_TRUE(msg.cannotComplete());
   }

   //a packet id can only come once, first packets included
   for (auto types : {std::make_pair(PT::FragmentHeader, PT::FragmentPacket),
      std::make_pair(PT::FirstSegment, PT::Segment)}) {
      Network::WebSocketMessagePartial msg;
      ASSERT_TRUE(parse(msg, makePacket(10, 3, types.first, body.getRef())));
      EXPECT_FALSE(parse(msg, makePacket(10, 3, types.first, body.getRef())));
      ASSERT_TRUE(parse(msg, makePacket(10, 1, types.second, body.getRef())));
      EXPECT_FALSE(parse(msg, makePacket(10, 1, types.second, body.getRef())));
   }
}

////
TEST_F(WebSocketMessageTests, ClientConnection_ShortPacket)
{
   /*
   Before the AEAD handshake, packets reach processReadQueue straight off
   the socket. One too short to carry a type closes the connection.
   */
   auto peers = std::make_shared<NetworkPeers::ServerStore>();
   for (unsigned size=1; size<5; size++) {
      ClientConnection conn(nullptr, size, peers->getView(), true);
      conn.readQueue_->push_back(TestUtils::zeroedBytes(size));

      EXPECT_NO_THROW(conn.processReadQueue(nullptr, nullptr)) <<
         "size: " << size;
      EXPECT_EQ(conn.run_->load(), -1) << "size: " << size;
   }
}

////////////////////////////////////////////////////////////////////////////////
////////////////////////////////////////////////////////////////////////////////
////////////////////////////////////////////////////////////////////////////////
class ScrAddrFilterTests : public ::testing::Test
{
protected:
   void SetUp() override
   {
      FileUtils::removeDirectory(homedir_);
      FileUtils::removeDirectory(ldbdir_);
      FileUtils::createDirectory(homedir_);
      FileUtils::createDirectory(ldbdir_);

      Config::reset();
      Config::DBSettings::setServiceType(SERVICE_UNITTEST);
      Config::parseArgs({
         "--datadir=./fakehomedir",
         "--dbdir=./ldbtestdir",
         "--db-type=DB_BARE",
         "--offline"
         }, Config::ProcessType::DB);
      iface_ = new LMDBBlockDatabase{ldbdir_};
      iface_->openDatabases();
   }

   void TearDown() override
   {
      iface_->closeDatabases();
      delete iface_;
      iface_ = nullptr;

      FileUtils::removeDirectory(homedir_);
      FileUtils::removeDirectory(ldbdir_);
      Config::reset();
      CLEANUP_ALL_TIMERS();
   }

   /////////////////////////////////////////////////////////////////////////////
   //scrAddr filter running against a bdm state of our choosing
   class ScrAddrFilter_ControlledBDM : public ScrAddrFilter
   {
   private:
      const std::shared_ptr<Blockchain> blockchain_;

   public:
      std::atomic<BDMState> state{BDMState::Initializing};

      ScrAddrFilter_ControlledBDM(LMDBBlockDatabase* db, uint16_t sdbiId,
         std::shared_ptr<Blockchain> bc) :
         ScrAddrFilter(db, sdbiId), blockchain_(bc)
      {}

      ~ScrAddrFilter_ControlledBDM() override
      {
         //the filter thread calls our overrides, stop it while they exist
         shutdown();
      }

   protected:
      bool bdmIsRunning() const override
      {
         return true;
      }

      BDMState waitOnBDMReady(std::chrono::milliseconds) const override
      {
         auto current = state.load();
         if (current == BDMState::Uninitialized ||
            current == BDMState::Initializing) {
            std::this_thread::sleep_for(10ms);
         }
         return current;
      }

      Hash32 applyBlockRangeToDB(
         uint32_t, const std::vector<std::string>&, bool) override
      {
         return Hash32{};
      }

      std::shared_ptr<Blockchain> blockchain() const override
      {
         return blockchain_;
      }

      std::shared_ptr<ScrAddrFilter> getNew(unsigned) override
      {
         return nullptr;
      }
   };

   //counts the calls to a registration batch callback
   class BatchCallbackTracker
   {
   private:
      std::promise<bool> firstCall_;

   public:
      std::atomic<unsigned> calls{0};
      std::future<bool> firstCall = firstCall_.get_future();

      RegistrationBatch::Callback get()
      {
         return [this](bool success) {
            if (calls.fetch_add(1) == 0) {
               firstCall_.set_value(success);
            }
         };
      }

      //empty address set: the batch completes as soon as the bdm is ready
      std::shared_ptr<RegistrationBatch> makeBatch(const std::string& id)
      {
         return std::make_shared<RegistrationBatch>(
            std::vector<std::string>{id}, std::vector<Types::ScrAddr>{},
            true, get());
      }
   };

   /////////////////////////////////////////////////////////////////////////////
   LMDBBlockDatabase* iface_;
   std::filesystem::path homedir_{"./fakehomedir"sv};
   std::filesystem::path ldbdir_{"./ldbtestdir"sv};
};

////
TEST_F(ScrAddrFilterTests, BatchHaltedWhileWaitingOnBDM)
{
   /*
   A client disconnecting while its registration batch waits on the bdm
   halts the batch: the filter should drop it and keep processing the
   batches that come after it, and the halted batch callback should fire
   only once
   */
   BatchCallbackTracker haltedTracker, nextTracker;
   auto haltedBatch = haltedTracker.makeBatch("halted");
   auto nextBatch = nextTracker.makeBatch("next");
   {
      ScrAddrFilter_ControlledBDM saf{iface_, 0x42, nullptr};
      saf.start();

      //let the filter pick up the batch and wait on the bdm, then halt it
      saf.pushAddressBatch(haltedBatch);
      std::this_thread::sleep_for(200ms);
      haltedBatch->halt();

      saf.pushAddressBatch(nextBatch);
      saf.state.store(BDMState::Ready);

      ASSERT_EQ(nextTracker.firstCall.wait_for(5s), std::future_status::ready);
      EXPECT_TRUE(nextTracker.firstCall.get());
   }

   //the filter thread is gone, all calls are in
   EXPECT_EQ(haltedTracker.calls.load(), 1U);
   EXPECT_EQ(nextTracker.calls.load(), 1U);
}

////
TEST_F(ScrAddrFilterTests, BDMInitFailed)
{
   /*
   Batches waiting on a bdm that failed to initialize fail, once each,
   and the filter moves on to the next batch
   */
   BatchCallbackTracker tracker1, tracker2;
   auto batch1 = tracker1.makeBatch("batch1");
   auto batch2 = tracker2.makeBatch("batch2");
   {
      ScrAddrFilter_ControlledBDM saf{iface_, 0x42, nullptr};

      //halt the batches before the filter goes away, a filter thread
      //looping on a batch only exits once it is halted
      auto haltBatches = [&batch1, &batch2](void*) {
         batch1->halt();
         batch2->halt();
      };
      std::unique_ptr<void, decltype(haltBatches)> haltOnExit(
         &saf, haltBatches);

      saf.state.store(BDMState::InitializationFailed);
      saf.start();
      saf.pushAddressBatch(batch1);
      saf.pushAddressBatch(batch2);

      ASSERT_EQ(tracker1.firstCall.wait_for(5s), std::future_status::ready);
      EXPECT_FALSE(tracker1.firstCall.get());
      ASSERT_EQ(tracker2.firstCall.wait_for(5s), std::future_status::ready);
      EXPECT_FALSE(tracker2.firstCall.get());

      //give a looping filter thread time to show
      std::this_thread::sleep_for(200ms);
      EXPECT_EQ(tracker1.calls.load(), 1U);
      EXPECT_EQ(tracker2.calls.load(), 1U);
   }
}

////
TEST_F(ScrAddrFilterTests, RegisterAgainAfterHaltedScan)
{
   /*
   The ids of a registration are committed before its scan. If that scan is
   given up on and the addresses are registered again, they have to keep their
   ids: with 2 ids for an address, the next start could load the first one,
   whose history stops where that scan did.
   */
   class ScanningFilter : public ScrAddrFilter_ControlledBDM
   {
   private:
      LMDBBlockDatabase* db_;
      std::function<Hash32(void)> scan_;

   public:
      ScanningFilter(LMDBBlockDatabase* db, uint16_t sdbiId,
         std::shared_ptr<Blockchain> bc, std::function<Hash32(void)> scan) :
         ScrAddrFilter_ControlledBDM(db, sdbiId, bc), db_(db), scan_(scan)
      {
         state.store(BDMState::Ready);
      }

      ~ScanningFilter() override
      {
         shutdown();
      }

   protected:
      Hash32 applyBlockRangeToDB(
         uint32_t, const std::vector<std::string>&, bool) override
      {
         return scan_();
      }

      std::shared_ptr<ScrAddrFilter> getNew(unsigned id) override
      {
         return std::make_shared<ScanningFilter>(
            db_, id, blockchain(), scan_);
      }
   };

   auto blockchain = std::make_shared<Blockchain>(
      Config::BitcoinSettings::getGenesisBlockHash());
   {
      //the genesis block, after its magic word and size
      auto blkPath = homedir_ / "blk00000.dat";
      TestUtils::setBlocks({ "0" }, blkPath);
      std::ifstream blkFile(blkPath, std::ios::binary);
      std::vector<char> rawBlk{std::istreambuf_iterator<char>(blkFile), {}};
      ASSERT_GE(rawBlk.size(), 88U);
      BinaryData rawHeader(
         (const uint8_t*)rawBlk.data() + 8, HEADER_SIZE);
      auto header = std::make_shared<BlockHeader>(rawHeader.getRef());
      header->setRawData(std::move(rawHeader));
      blockchain->stageNewHeaders({header});
      blockchain->organize(true, false);
   }

   std::vector<Types::ScrAddr> addrs;
   for (unsigned i = 0; i < 300; i++) {
      addrs.emplace_back(Cryptography::PRNG::fortuna.generateRandom(21));
   }
   auto topHash = blockchain->getGenesisHeader()->getThisHash();

   ScrAddrIdMap ids;
   {
      //the first scan is given up on, the second one gets to the top
      std::atomic<unsigned> scans{0};
      ScanningFilter saf{iface_, 0, blockchain, [&scans, &topHash]() {
         return scans.fetch_add(1) == 0 ? Hash32{} : topHash;
      }};
      saf.start();
      saf.updateScannedHash(topHash);

      auto registerAddrs = [&saf, &addrs]() {
         auto done = std::make_shared<std::promise<bool>>();
         auto fut = done->get_future();
         saf.pushAddressBatch(std::make_shared<RegistrationBatch>(
            std::vector<std::string>{"wallet"}, addrs, false,
            [done](bool success) { done->set_value(success); }));
         return fut.wait_for(5s) == std::future_status::ready && fut.get();
      };
      EXPECT_FALSE(registerAddrs());
      EXPECT_TRUE(saf.getScrAddrIds().empty());
      EXPECT_TRUE(registerAddrs());
      ids = saf.getScrAddrIds();
      ASSERT_EQ(ids.size(), addrs.size());
   }

   //same ids after a restart, nothing to scan again
   ScrAddrFilter_ControlledBDM saf{iface_, 0, nullptr};
   saf.start();
   EXPECT_TRUE(saf.getScrAddrIds() == ids);
   EXPECT_EQ(saf.headerHashToScanFrom(), topHash);
}

////
TEST_F(ScrAddrFilterTests, AddressWithSeveralIds)
{
   /*
   A db from before the ids were kept can have several of them for an address,
   with its history split between them: only one is kept, and all addresses
   are scanned again, once.
   */
   auto addr = Cryptography::PRNG::fortuna.generateRandom(21);
   auto otherAddr = Cryptography::PRNG::fortuna.generateRandom(21);
   auto addIds = [this](
      const std::vector<std::pair<Types::ScrAddrId, BinaryData>>& ids)
   {
      auto tx = iface_->beginTransaction(
         DB_SELECT::SCRADDR, LMDB::Mode::ReadWrite);
      for (const auto& [id, scrAddr] : ids) {
         tx->insert(
            LMDB::DataRef{sizeof(id), (const char*)&id},
            LMDB::DataRef{scrAddr.getSize(), scrAddr.getPtr()});
      }
   };

   Hash32 topHash;
   topHash.data[0] = 1;
   auto load = [this]()
   {
      ScrAddrFilter_ControlledBDM saf{iface_, 0, nullptr};
      saf.start();
      return std::make_pair(saf.getScrAddrIds(), saf.headerHashToScanFrom());
   };
   auto setScanned = [this, &topHash]()
   {
      ScrAddrFilter_ControlledBDM saf{iface_, 0, nullptr};
      saf.updateScannedHash(topHash);
   };

   //one id per address, scanned to the top
   addIds({ {2, addr}, {3, otherAddr} });
   EXPECT_FALSE(load().second.valid());
   setScanned();
   EXPECT_EQ(load().second, topHash);

   //more ids for the same addresses: the highest ones are kept, start over
   addIds({ {4, otherAddr}, {256, addr}, {257, addr} });
   const ScrAddrIdMap expected{ {addr, 257}, {otherAddr, 4} };
   auto loaded = load();
   EXPECT_TRUE(loaded.first == expected);
   EXPECT_FALSE(loaded.second.valid());

   //only once
   setScanned();
   loaded = load();
   EXPECT_TRUE(loaded.first == expected);
   EXPECT_EQ(loaded.second, topHash);
}

////////////////////////////////////////////////////////////////////////////////
TEST(ConfigTests, ServerMode)
{
   std::filesystem::path homedir("./fakehomedir");
   FileUtils::removeDirectory(homedir);
   std::filesystem::create_directory(homedir);

   auto parse = [](const std::vector<std::string>& extra)
   {
      Armory::Config::reset();
      std::vector<std::string> args{"--datadir=./fakehomedir", "--offline"};
      args.insert(args.end(), extra.begin(), extra.end());
      Armory::Config::parseArgs(args, Armory::Config::ProcessType::DB);
   };
   using Armory::Config::NetworkSettings;
   using Armory::Config::ServerMode;

   //no flag: 127.0.0.1, 1-way auth
   parse({});
   EXPECT_EQ(NetworkSettings::serverMode(), ServerMode::OneWayLocal);
   EXPECT_TRUE(NetworkSettings::oneWayAuth());
   EXPECT_FALSE(NetworkSettings::isPublic());

   //--ephemeral: 127.0.0.1, 2-way auth
   parse({"--ephemeral"});
   EXPECT_EQ(NetworkSettings::serverMode(), ServerMode::TwoWayLocal);
   EXPECT_FALSE(NetworkSettings::oneWayAuth());
   EXPECT_FALSE(NetworkSettings::isPublic());

   //--public: all interfaces, 1-way auth
   parse({"--public"});
   EXPECT_EQ(NetworkSettings::serverMode(), ServerMode::OneWayPublic);
   EXPECT_TRUE(NetworkSettings::oneWayAuth());
   EXPECT_TRUE(NetworkSettings::isPublic());

   //--public-withauth: all interfaces, 2-way auth
   parse({"--public-withauth"});
   EXPECT_EQ(NetworkSettings::serverMode(), ServerMode::TwoWayPublic);
   EXPECT_FALSE(NetworkSettings::oneWayAuth());
   EXPECT_TRUE(NetworkSettings::isPublic());

   //mode conflicts are caught at parseArgs
   EXPECT_THROW(parse({"--public", "--public-withauth"}), DbErrorMsg);
   EXPECT_THROW(parse({"--public", "--ephemeral"}), DbErrorMsg);
   EXPECT_THROW(parse({"--public-withauth", "--ephemeral"}), DbErrorMsg);

   Armory::Config::reset();
   FileUtils::removeDirectory(homedir);
}

////////////////////////////////////////////////////////////////////////////////
TEST(PRNGTest, FortunaTest)
{
   unsigned sampleSize = 1000000;

   auto checkPools = [](
      const std::set<SecureBinaryData>& p1,
      const std::set<SecureBinaryData>& p2,
      size_t sampleSize, size_t len)
      ->std::vector<unsigned>
   {
      unsigned collisionP1 = 0;
      unsigned collisionP2 = 0;
      unsigned collisions = 0;
      unsigned offSizes = 0;
      if (p1.size() != sampleSize) {
         collisionP1 = sampleSize - p1.size();
      }
      if (p2.size() != sampleSize) {
         collisionP2 = sampleSize - p2.size();
      }

      for (auto& data : p1) {
         if (data.getSize() != len) {
            ++offSizes;
         }
         auto iter = p2.find(data);
         if (iter != p2.end()) {
            ++collisions;
         }
      }

      for (auto& data : p2) {
         if (data.getSize() != len) {
            ++offSizes;
         }
      }

      return { collisionP1, collisionP2, collisions, offSizes };
   };

   Cryptography::PRNG::Fortuna prng1;
   Cryptography::PRNG::Fortuna prng2;

   //conscutive
   std::set<SecureBinaryData> pool1, pool2;
   for (unsigned i=0; i < sampleSize; i++) {
      pool1.insert(prng1.generateRandom(32));
   }
   for (unsigned i=0; i < sampleSize; i++) {
      pool2.insert(prng2.generateRandom(32));
   }
   auto check1 = checkPools(pool1, pool2, sampleSize, 32);
   EXPECT_EQ(check1[0], 0ULL);
   EXPECT_EQ(check1[1], 0ULL);
   EXPECT_EQ(check1[2], 0ULL);
   EXPECT_EQ(check1[3], 0ULL);

   //interlaced
   std::set<SecureBinaryData> pool3, pool4;
   auto thread2 = [&pool4, &prng2, &sampleSize]
   {
      for (unsigned i=0; i<sampleSize; i++) {
         pool4.insert(prng2.generateRandom(32));
      }
   };

   std::thread thr2(thread2);
   for (unsigned i=0; i<sampleSize; i++) {
      pool3.insert(prng1.generateRandom(32));
   }
   thr2.join();

   auto check2 = checkPools(pool3, pool4, sampleSize, 32);
   EXPECT_EQ(check2[0], 0ULL);
   EXPECT_EQ(check2[1], 0ULL);
   EXPECT_EQ(check2[2], 0ULL);
   EXPECT_EQ(check2[3], 0ULL);

   //cross checks
   auto check3 = checkPools(pool1, pool3, sampleSize, 32);
   EXPECT_EQ(check3[0], 0ULL);
   EXPECT_EQ(check3[1], 0ULL);
   EXPECT_EQ(check3[2], 0ULL);
   EXPECT_EQ(check3[3], 0ULL);

   auto check4 = checkPools(pool1, pool4, sampleSize, 32);
   EXPECT_EQ(check4[0], 0ULL);
   EXPECT_EQ(check4[1], 0ULL);
   EXPECT_EQ(check4[2], 0ULL);
   EXPECT_EQ(check4[3], 0ULL);

   auto check5 = checkPools(pool2, pool3, sampleSize, 32);
   EXPECT_EQ(check5[0], 0ULL);
   EXPECT_EQ(check5[1], 0ULL);
   EXPECT_EQ(check5[2], 0ULL);
   EXPECT_EQ(check5[3], 0ULL);

   auto check6 = checkPools(pool2, pool4, sampleSize, 32);
   EXPECT_EQ(check6[0], 0ULL);
   EXPECT_EQ(check6[1], 0ULL);
   EXPECT_EQ(check6[2], 0ULL);
   EXPECT_EQ(check6[3], 0ULL);

   //odd size pulls
   std::set<SecureBinaryData> pool5, pool6;
   for (unsigned i=0; i<100; i++) {
      pool5.insert(prng1.generateRandom(15));
   }
   for (unsigned i=0; i<100; i++) {
      pool6.insert(prng2.generateRandom(15));
   }

   auto check7 = checkPools(pool5, pool6, 100, 15);
   EXPECT_EQ(check7[0], 0ULL);
   EXPECT_EQ(check7[1], 0ULL);
   EXPECT_EQ(check7[2], 0ULL);
   EXPECT_EQ(check7[3], 0ULL);

   //
   std::set<SecureBinaryData> pool7, pool8;
   for (unsigned i=0; i<100; i++) {
      pool7.insert(prng1.generateRandom(70));
   }
   for (unsigned i=0; i<100; i++) {
      pool8.insert(prng2.generateRandom(70));
   }

   auto check8 = checkPools(pool7, pool8, 100, 70);
   EXPECT_EQ(check8[0], 0ULL);
   EXPECT_EQ(check8[1], 0ULL);
   EXPECT_EQ(check8[2], 0ULL);
   EXPECT_EQ(check8[3], 0ULL);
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

   // Required by libbtc.
   Cryptography::ECDSA::setupContext();

   //LOGENABLESTDOUT();
   LOGDISABLESTDOUT();

   testing::InitGoogleTest(&argc, argv);
   int exitCode = RUN_ALL_TESTS();

   // Required by libbtc.
   Cryptography::ECDSA::shutdown();

   FLUSHLOG();
   CLEANUPLOG();

   return exitCode;
}
