##############################################################################
#                                                                            #
# Copyright (C) 2011-2015, Armory Technologies, Inc.                         #
# Distributed under the GNU Affero General Public License (AGPL v3)          #
# See LICENSE or http://www.gnu.org/licenses/agpl.html                       #
#                                                                            #
# Copyright (C) 2016-2024, goatpig                                           #
#  Distributed under the MIT license                                         #
#  See LICENSE-MIT or https://opensource.org/licenses/MIT                    #
#                                                                            #
##############################################################################

from qtpy import QtWidgets

from armoryengine.ArmoryUtils import LOGINFO, LOGERROR, parseBitcoinURI, \
   coin2str, ADDRBYTE, P2SHBYTE, SCRADDR_P2WPKH_BYTE, SCRADDR_P2WSH_BYTE, \
   BLOCKCHAINS, MAGIC_BYTES
from armoryengine.BDM import TheBDM, \
   BDM_BLOCKCHAIN_READY, BDM_UNINITIALIZED, BDM_OFFLINE
from armoryengine.CppBridge import TheBridge

from qtdialogs.qtdefines import USERMODE
from qtdialogs.DlgSendBitcoins import DlgSendBitcoins

################################################################################
class UriHandler(object):
   """
   Handles the "bitcoin:" links of the main window. The strings go through
   its tr(), that's where their translations are.
   """
   def __init__(self, main):
      self.main = main

      #links clicked before the BDM was ready
      self.delayedLinks = []

   #############################################################################
   def setupUriRegistration(self, justDoIt=False):
      pass

   #############################################################################
   def parseUriLink(self, uriStr, click=True):
      if len(uriStr) < 1:
         QtWidgets.QMessageBox.critical(self.main, self.main.tr('No URL String'),
               self.main.tr('You have not entered a URL String yet. '
               'Please go back and enter a URL String.'), QtWidgets.QMessageBox.Ok)
         return {}
      LOGINFO('URI link clicked!')
      LOGINFO('The following URI string was parsed:')
      LOGINFO(uriStr.replace('%','%%'))

      try:
         uriDict = parseBitcoinURI(uriStr)
      except:
         # malformed uri, make the dict empty, which will trigger the warning
         uriDict = {}

      if TheBDM.getState() in (BDM_OFFLINE,BDM_UNINITIALIZED):
         LOGERROR('Clicked or entered "bitcoin:" link in offline mode.')
         self.main.bringArmoryToFront()
         if click:
            QtWidgets.QMessageBox.warning(self.main, self.main.tr('Offline Mode'),
               self.main.tr('You clicked on a "bitcoin:" link, but Armory is in '
               'offline mode, and is not capable of creating transactions. '
               'Using links will only work if Armory is connected '
               'to the Bitcoin network!'), QtWidgets.QMessageBox.Ok)
         else:
            QtWidgets.QMessageBox.warning(self.main, self.main.tr('Offline Mode'),
               self.main.tr('You entered a "bitcoin:" link, but Armory is in '
               'offline mode, and is not capable of creating transactions. '
               'Using links will only work if Armory is connected '
               'to the Bitcoin network!'), QtWidgets.QMessageBox.Ok)
         return {}

      if len(uriDict)==0:
         if click:
            warnMsg = (self.main.tr('It looks like you just clicked a "bitcoin:" link, but that link is malformed.'))
         else:
            warnMsg = (self.main.tr('It looks like you just entered a "bitcoin:" link, but that link is malformed.'))
         if self.main.usermode == USERMODE.Standard:
            warnMsg += (self.main.tr('Please check the source of the link and enter the transaction manually.'))
         else:
            warnMsg += self.main.tr('The raw URI string is:\n\n') + uriStr
         QtWidgets.QMessageBox.warning(self.main, self.main.tr('Invalid URI'), warnMsg, QtWidgets.QMessageBox.Ok)
         LOGERROR(warnMsg.replace('\n', ' '))
         return {}

      if 'address' not in uriDict:
         if click:
            QtWidgets.QMessageBox.warning(self.main, self.main.tr('No Address'),
               self.main.tr('The "bitcoin:" link you just clicked '
               'does not even contain an address!  There is nothing that '
               'Armory can do with this link!'), QtWidgets.QMessageBox.Ok)
         else:
            QtWidgets.QMessageBox.warning(self.main, self.main.tr('No Address'),
               self.main.tr('The "bitcoin:" link you just entered '
               'does not even contain an address!  There is nothing that '
               'Armory can do with this link!'), QtWidgets.QMessageBox.Ok)
         LOGERROR('No address in "bitcoin:" link!  Nothing to do!')
         return {}

      # Verify the URI is for the same network as this Armory instance. The
      # bridge parses base58 and bech32 addresses and only takes bech32 ones
      # for this network; base58 ones carry their network in the prefix.
      try:
         scrAddr = TheBridge.scriptUtils.getScrAddrForAddrStr(
            uriDict['address'])
         onThisNetwork = scrAddr[0:1] in (ADDRBYTE, P2SHBYTE,
            SCRADDR_P2WPKH_BYTE, SCRADDR_P2WSH_BYTE)
      except Exception:
         onThisNetwork = False

      if not onThisNetwork:
         netName = BLOCKCHAINS.get(MAGIC_BYTES, 'this network')
         if click:
            QtWidgets.QMessageBox.warning(self.main, self.main.tr('Invalid Address'),
               self.main.tr('The address for the "bitcoin:" link you just clicked is '
               'not a valid address on the <b>%s</b>.' % netName),
               QtWidgets.QMessageBox.Ok)
         else:
            QtWidgets.QMessageBox.warning(self.main, self.main.tr('Invalid Address'),
               self.main.tr('The address for the "bitcoin:" link you just entered is '
               'not a valid address on the <b>%s</b>.' % netName),
               QtWidgets.QMessageBox.Ok)
         LOGERROR('URI link address is not valid on this network')
         return {}

      # If the URI contains "req-" strings we don't recognize, throw error
      recognized = ['address','version','amount','label','message']
      for key,value in uriDict.items():
         if key.startswith('req-') and not key[4:] in recognized:
            if click:
               QtWidgets.QMessageBox.warning(self.main, self.main.tr('Unsupported URI'), self.main.tr('The "bitcoin:" link '
                  'you just clicked contains fields that are required but not '
                  'recognized by Armory.  This may be an older version of Armory, '
                  'or the link you clicked on uses an exotic, unsupported format. '
                  '<br><br>The action cannot be completed.'''), QtWidgets.QMessageBox.Ok)
            else:
               QtWidgets.QMessageBox.warning(self.main, self.main.tr('Unsupported URI'), self.main.tr('The "bitcoin:" link '
                  'you just entered contains fields that are required but not '
                  'recognized by Armory.  This may be an older version of Armory, '
                  'or the link you entered on uses an exotic, unsupported format. '
                  '<br><br>The action cannot be completed.'), QtWidgets.QMessageBox.Ok)
            LOGERROR('URI link contains unrecognized req- fields.')
            return {}

      return uriDict

   #############################################################################
   def uriLinkClicked(self, uriStr):
      LOGINFO('uriLinkClicked')
      if TheBDM.getState()==BDM_OFFLINE:
         QtWidgets.QMessageBox.warning(self.main, self.main.tr('Offline'),
            self.main.tr('You just clicked on a "bitcoin:" link, but Armory is offline '
            'and cannot send transactions.  Please click the link '
            'again when Armory is online.'), \
            QtWidgets.QMessageBox.Ok)
         return
      elif not TheBDM.getState()==BDM_BLOCKCHAIN_READY:
         # BDM isnt ready yet, save the link for processDelayedLinks, which
         # finishLoadBlockchainGUI calls
         self.delayedLinks.append(uriStr)
         return

      uriDict = self.parseUriLink(uriStr)

      if len(uriDict)>0:
         self.main.bringArmoryToFront()
         return self.uriSendBitcoins(uriDict)

   #############################################################################
   def processDelayedLinks(self):
      links = self.delayedLinks
      self.delayedLinks = []
      for uriStr in reversed(links):
         self.uriLinkClicked(uriStr)

   #############################################################################
   def uriSendBitcoins(self, uriDict):
      # Because Bitcoin Core doesn't store the message= field we have to assume
      # that the label field holds the Tx-info.  So we concatenate them for
      # the display message
      uri_has = lambda s: s in uriDict

      haveLbl = uri_has('label')
      haveMsg = uri_has('message')

      newMsg = ''
      if haveLbl and haveMsg:
         newMsg = uriDict['label'] + ': ' + uriDict['message']
      elif not haveLbl and haveMsg:
         newMsg = uriDict['message']
      elif haveLbl and not haveMsg:
         newMsg = uriDict['label']

      descrStr = self.main.tr('You just clicked on a "bitcoin:" link requesting bitcoins '
                'to be sent to the following address:<br> ')

      descrStr += self.main.tr('<br>--<b>Address</b>:\t%s ' % uriDict['address'])

      #if uri_has('label'):
         #if len(uriDict['label'])>30:
            #descrStr += '(%s...)' % uriDict['label'][:30]
         #else:
            #descrStr += '(%s)' % uriDict['label']

      amt = 0
      if uri_has('amount'):
         amt     = uriDict['amount']
         amtstr  = coin2str(amt, maxZeros=1)
         descrStr += self.main.tr('<br>--<b>Amount</b>:\t%s BTC' % amtstr)


      if newMsg:
         if len(newMsg)>60:
            descrStr += self.main.tr('<br>--<b>Message</b>:\t%s...' % newMsg[:60])
         else:
            descrStr += self.main.tr('<br>--<b>Message</b>:\t%s' % newMsg)

      uriDict['message'] = newMsg

      if not uri_has('amount'):
         descrStr += (self.main.tr('<br><br>There is no amount specified in the link, so '
            'you can decide the amount after selecting a wallet to use '
            'for this transaction. '))
      else:
         descrStr += self.main.tr('<br><br><b>The specified amount <u>can</u> be changed</b> on the '
            'next screen before hitting the "Send" button. ')


      if self.main.wallets.empty():
         reply = QtWidgets.QMessageBox.information(self.main, self.main.tr('No Wallets!'), self.main.tr(
            'You just clicked on a "bitcoin:" link to send money, but you '
            'currently have no wallets!  Would you like to create a wallet '
            'now?'), QtWidgets.QMessageBox.Yes | QtWidgets.QMessageBox.No)
         if reply==QtWidgets.QMessageBox.Yes:
            self.main.startWalletWizard()
         return False
      else:
         dlg = DlgSendBitcoins(
            self.main.getSelectedWallet(), self.main, self.main)
         dlg.frame.prefillFromURI(uriDict)
         dlg.exec_()
      return True
