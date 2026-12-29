##############################################################################
#                                                                            #
#  Distributed under the MIT license                                         #
#  See LICENSE-MIT or https://opensource.org/licenses/MIT                    #
#                                                                            #
##############################################################################
'''
secp256k1 arithmetic for the EC calculator dialog. It isn't constant time: the
wallets don't use it, their crypto is in C++.
'''
P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

# Points are (x, y) tuples, None is the point at infinity

################################################################################
def isOnCurve(point: tuple) -> bool:
   x, y = point
   return x < P and y < P and (y*y - x*x*x - 7) % P == 0

################################################################################
def multiplyScalars(a: int, b: int) -> int:
   return a * b % N

################################################################################
def addPoints(a: tuple | None, b: tuple | None) -> tuple | None:
   if a is None:
      return b
   if b is None:
      return a

   ax, ay = a
   bx, by = b
   if ax != bx:
      slope = (by - ay) * pow(bx - ax, -1, P)
   elif ay == by:
      # no point of this curve has y = 0
      slope = 3 * ax * ax * pow(2 * ay, -1, P)
   else:
      return None
   x = (slope * slope - ax - bx) % P
   return x, (slope * (ax - x) - ay) % P

################################################################################
def multiplyPoint(scalar: int, point: tuple) -> tuple | None:
   result = None
   while scalar:
      if scalar & 1:
         result = addPoints(result, point)
      point = addPoints(point, point)
      scalar >>= 1
   return result
