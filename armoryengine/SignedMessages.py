##############################################################################
#                                                                            #
#  Distributed under the MIT license                                         #
#  See LICENSE-MIT or https://opensource.org/licenses/MIT                    #
#                                                                            #
##############################################################################
'''
Text blocks for signed messages (RFC2440 style): Clearsign keeps the message
readable, Base64 packs the signature and the message together. This only deals
with the text, signing and verifying take place in C++.
'''
import base64

RN = '\r\n'
CLEARSIGN = 'BITCOIN SIGNED MESSAGE'
BASE64 = 'BITCOIN MESSAGE'
SIGNATURE = 'BITCOIN SIGNATURE'
SIG_SIZE = 65

################################################################################
class SignedMessageError(Exception):
   pass

################################################################################
def crc24(data: bytes) -> bytes:
   crc = 0xB704CE
   for byte in data:
      crc ^= byte << 16
      for _ in range(8):
         crc <<= 1
         if crc & 0x1000000:
            crc ^= 0x1864CFB
   return (crc & 0xFFFFFF).to_bytes(3, 'little')

################################################################################
def normalizeText(text: str) -> str:
   # CRLF line endings, no trailing whitespaces
   return RN.join(line.rstrip(' \t\r') for line in text.split('\n'))

################################################################################
def getBlockMessage(text: str) -> str:
   # The message as it goes in a block, which is also what gets signed. Lines
   # that start with a dash are escaped, so as not to be read as a block marker
   return RN.join('- ' + line if line.startswith('-') else line
      for line in normalizeText(text).split(RN))

################################################################################
def _encode(name: str, data: bytes, headers: tuple = ()) -> str:
   b64 = base64.b64encode(data).decode('ascii')
   lines = [f'-----BEGIN {name}-----', *headers, '']
   lines += [b64[i:i+64] for i in range(0, len(b64), 64)]
   lines += ['=' + base64.b64encode(crc24(data)).decode('ascii')]
   lines += [f'-----END {name}-----']
   return RN.join(lines)

################################################################################
def makeClearsignBlock(message: str, sig: bytes) -> str:
   return RN.join([f'-----BEGIN {CLEARSIGN}-----', '', message,
      _encode(SIGNATURE, sig)])

################################################################################
def makeBase64Block(message: str, sig: bytes) -> str:
   # Older versions only read these with a header
   return _encode(BASE64, sig + message.encode('ascii'),
      ('Comment: Signed by Bitcoin Armory',))

################################################################################
def decodeSignature(text: str) -> bytes:
   try:
      return base64.b64decode(''.join(text.split()), validate=True)
   except ValueError as e:
      raise SignedMessageError('invalid base64 data') from e

################################################################################
def _skipHeaders(text: str) -> str:
   # Headers ("Comment: ...") run until the first empty line
   headers, found, body = text.partition(RN + RN)
   if not found:
      raise SignedMessageError('incomplete block')
   return body

################################################################################
def _decode(block: str, name: str) -> bytes:
   # Takes a block without its first line
   body, found, _ = block.partition(RN + f'-----END {name}-----')
   if not found:
      raise SignedMessageError('incomplete block')

   b64, found, crc = _skipHeaders(body).rpartition(RN + '=')
   if not found:
      raise SignedMessageError('missing checksum')
   data = decodeSignature(b64)
   if decodeSignature(crc) != crc24(data):
      raise SignedMessageError('checksum mismatch')
   return data

################################################################################
def readBlock(text: str) -> tuple[bytes, str]:
   '''
   Returns the signature and the signed message
   '''
   # The markers only count at the start of a line, see getBlockMessage
   text = RN + normalizeText(text)

   # The message of a Clearsign block runs until its signature block
   _, found, block = text.partition(RN + f'-----BEGIN {CLEARSIGN}-----')
   if found:
      message, found, sigBlock = block.partition(
         RN + f'-----BEGIN {SIGNATURE}-----')
      if not found:
         raise SignedMessageError('incomplete block')
      return _decode(sigBlock, SIGNATURE), _skipHeaders(message)

   _, found, block = text.partition(RN + f'-----BEGIN {BASE64}-----')
   if not found:
      raise SignedMessageError('no signed message block found')
   data = _decode(block, BASE64)
   try:
      return data[:SIG_SIZE], data[SIG_SIZE:].decode('ascii')
   except UnicodeDecodeError as e:
      raise SignedMessageError('the message is not ASCII') from e
