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

import base64
import html

from qtpy import QtGui, QtWidgets

from armoryengine.ArmoryUtils import LOGERROR, LOGWARN, isASCII
from armoryengine.CppBridge import BridgeError, TheBridge
from armoryengine.SignedMessages import SignedMessageError, decodeSignature, \
   getBlockMessage, makeBase64Block, makeClearsignBlock, readBlock
from qtdialogs.ArmoryDialog import ArmoryDialog
from qtdialogs.DlgUnlockWallet import UnlockWalletHandler
from qtdialogs.qtdefines import MSGBOX, QRichLabel, makeHorizFrame
from qtdialogs.MsgBoxCustom import MsgBoxCustom
from qtdialogs.DlgAddressBook import createAddrBookButton
from ui.QtExecuteSignal import TheSignalExecution

class MessageSigningVerificationDialog(ArmoryDialog):

   def __init__(self, parent=None, main=None):
      super(MessageSigningVerificationDialog, self).__init__(parent, main)
      layout = QtWidgets.QVBoxLayout()
      self.setWindowTitle(self.tr("Message Signing/Verification"))
      self.setWindowIcon(QtGui.QIcon( self.main.iconfile))
      self.setMinimumWidth(600)
      
      tabbedPanel = QtWidgets.QTabWidget()
      messageSigningTab = MessageSigningWidget(parent, main)
      bareSignatureVerificationTab = BareSignatureVerificationWidget(parent, main)
      signedMsgBlockVerificationTab = SignedMessageBlockVerificationWidget(parent, main)
      tabbedPanel.addTab(messageSigningTab, self.tr("Sign Message"))
      tabbedPanel.addTab(bareSignatureVerificationTab, self.tr("Verify Bare Signature"))
      tabbedPanel.addTab(signedMsgBlockVerificationTab, self.tr("Verify Signed Message Block"))
      layout.addWidget(tabbedPanel)
      
      self.goBackButton = QtWidgets.QPushButton(self.tr("Done"))
      actionButtonBox = QtWidgets.QDialogButtonBox()
      actionButtonBox.addButton(self.goBackButton, QtWidgets.QDialogButtonBox.RejectRole)
      layout.addWidget(actionButtonBox)

      self.setLayout(layout)
      self.goBackButton.clicked.connect(self.reject)

   def clearFields(self):
      self.addressLineEdit.setText('')
      self.messageTextEdit.setPlainText('')
      self.signatureDisplay.setPlainText('')


class MessageSigningWidget(QtWidgets.QWidget):

   def __init__(self, parent=None, main=None):
      super(MessageSigningWidget, self).__init__(parent)
      self.main = main
      signMessageLayout = QtWidgets.QGridLayout()
      self.setMinimumWidth(800)

      # Pick an Address in Row 0 of the grid layout
      addressLabel = QtWidgets.QLabel(self.tr('Sign with Address:'))
      self.addressLineEdit = QtWidgets.QLineEdit()
      self.addressBookButton = createAddrBookButton(self, self.addressLineEdit, None,
                                                    selectMineOnly=True, showLockboxes=False)
      signMessageLayout.addWidget(addressLabel,      0, 0)
      signMessageLayout.addWidget(self.addressLineEdit,  0, 1)
      signMessageLayout.addWidget(self.addressBookButton,  0, 2)

      # Create a message in Row 1
      messageLabel = QtWidgets.QLabel(self.tr("Message to sign:"))
      self.messageTextEdit = QtWidgets.QTextEdit()
      self.messageTextEdit.setAcceptRichText(False)
      self.messageTextEdit.setStyleSheet("font: 9pt \"Courier\";")
      signMessageLayout.addWidget(messageLabel,          1, 0)
      signMessageLayout.addWidget(self.messageTextEdit,  1, 1, 1, 2)

      # Create a row with just a sign message button
      self.bareSigButton = QtWidgets.QPushButton(self.tr('Bare Signature (Bitcoin Core Compatible)'))
      self.base64SigButton = QtWidgets.QPushButton(self.tr('Base64 Signature'))
      self.clearSigButton = QtWidgets.QPushButton(self.tr('Clearsign Signature'))
      sigButtonFrame = makeHorizFrame([self.bareSigButton,\
                                        self.base64SigButton,\
                                        self.clearSigButton,\
                                        'Stretch'])
      signMessageLayout.addWidget(sigButtonFrame,  2, 1, 1, 3)

      # Create a Signature display
      signatureLabel = QtWidgets.QLabel(self.tr('Message Signature:'))
      self.signatureDisplay = QtWidgets.QTextEdit()
      self.signatureDisplay.setReadOnly(True)
      self.signatureDisplay.setStyleSheet("font: 9pt \"Courier\"; background-color: #bbbbbb;")
      signMessageLayout.addWidget(signatureLabel,         3, 0)
      signMessageLayout.addWidget(self.signatureDisplay,  3, 1, 1, 2)

      self.copySignatureButton = QtWidgets.QPushButton(self.tr("Copy Signature"))
      self.clearFieldsButton = QtWidgets.QPushButton(self.tr("Clear All"))
      buttonFrame = makeHorizFrame([self.copySignatureButton, self.clearFieldsButton,'Stretch'])
      signMessageLayout.addWidget(buttonFrame, 4, 1, 1, 3)

      self.setLayout(signMessageLayout)
      self.bareSigButton.clicked.connect(self.bareSignMessage)
      self.base64SigButton.clicked.connect(self.base64SignMessage)
      self.clearSigButton.clicked.connect(self.clearSignMessage)
      self.copySignatureButton.clicked.connect(self.copySignature)
      self.clearFieldsButton.clicked.connect(self.clearFields)

   def signMessage(self, message, formatSignature):
      '''
      Signs in the bridge, which asks for the passphrase if the wallet is
      encrypted, then shows what formatSignature makes of the signature
      '''
      if not isASCII(message):
         QtWidgets.QMessageBox.warning(self, self.tr('Non ASCII Text'),
            self.tr('Message to sign must be ASCII'), QtWidgets.QMessageBox.Ok)
         return

      try:
         scrAddr = TheBridge.scriptUtils.getScrAddrForAddrStr(
            self.addressLineEdit.text().strip())
      except BridgeError:
         QtWidgets.QMessageBox.warning(self, self.tr('Invalid Address'),
            self.tr('The signing address is invalid.'),
            QtWidgets.QMessageBox.Ok)
         return

      wallet = self.main.getWalletForAddrHash(scrAddr)
      if wallet is None or wallet.watchingOnly:
         QtWidgets.QMessageBox.warning(self, self.tr('Private Key Not Known'),
            self.tr('The private key is not known for this address.'),
            QtWidgets.QMessageBox.Ok)
         return

      def onReply(reply):
         if reply.success:
            signature, error = bytes(reply.wallet.signMessage), None
         else:
            signature, error = None, str(reply.error)
         TheSignalExecution.executeMethod(showResult, signature, error)

      def showResult(signature, error):
         self.unlockHandler = None
         self.setSigningEnabled(True)
         if signature is None:
            LOGERROR('failed to sign message: %s', error)
            QtWidgets.QMessageBox.warning(self, self.tr('Not Signed'),
               self.tr('The message was not signed:') + ' ' + error,
               QtWidgets.QMessageBox.Ok)
            return
         self.signatureDisplay.setPlainText(formatSignature(signature))

      # One at a time, and what gets signed stays on screen
      self.setSigningEnabled(False)
      self.signatureDisplay.setPlainText('')
      self.unlockHandler = UnlockWalletHandler(
         wallet.walletId, self.tr('Sign Message'), self.window())
      wallet.signMessage(scrAddr, message.encode('ascii'), onReply,
         self.unlockHandler)

   def setSigningEnabled(self, enabled):
      for widget in (self.addressLineEdit, self.addressBookButton,
         self.messageTextEdit, self.bareSigButton, self.base64SigButton,
         self.clearSigButton, self.clearFieldsButton):
         widget.setEnabled(enabled)

   def bareSignMessage(self):
      self.signMessage(self.messageTextEdit.toPlainText(),
         lambda sig: base64.b64encode(sig).decode('ascii'))

   def base64SignMessage(self):
      message = getBlockMessage(self.messageTextEdit.toPlainText())
      self.signMessage(message, lambda sig: makeBase64Block(message, sig))

   def clearSignMessage(self):
      message = getBlockMessage(self.messageTextEdit.toPlainText())
      self.signMessage(message, lambda sig: makeClearsignBlock(message, sig))

   def copySignature(self):
      clipb = QtWidgets.QApplication.clipboard()
      clipb.clear()
      clipb.setText(str(self.signatureDisplay.toPlainText()))

   def clearFields(self):
      self.addressLineEdit.setText('')
      self.messageTextEdit.setPlainText('')
      self.signatureDisplay.setPlainText('')

# Intended to be a base class
class SignatureVerificationWidget(QtWidgets.QWidget):

   def __init__(self, parent=None, main=None):
      super(SignatureVerificationWidget, self).__init__(parent)
      self.main = main
      self.signMessageLayout = QtWidgets.QGridLayout()
      self.setMinimumWidth(800)

      self.verifySignatureButton = QtWidgets.QPushButton(self.tr("Verify Signature"))
      self.clearFieldsButton = QtWidgets.QPushButton(self.tr("Clear All"))
      
      self.lblSigResult = QRichLabel('', doWrap=False)
      buttonFrame = makeHorizFrame([self.verifySignatureButton, self.clearFieldsButton,\
                                    'Stretch', self.lblSigResult])
      self.signMessageLayout.addWidget(buttonFrame, 3, 1, 1, 2)

      # Pick an Address in Row 0 of the grid layout
      addressLabel = QtWidgets.QLabel(self.tr('Signing Address:'))
      self.addressLineEdit = QtWidgets.QLineEdit()
      self.addressBookButton = createAddrBookButton(self, self.addressLineEdit, None,
                                                    selectMineOnly=True, showLockboxes=False)
      self.signMessageLayout.addWidget(addressLabel,      0, 0)
      self.signMessageLayout.addWidget(self.addressLineEdit,  0, 1)
      self.signMessageLayout.addWidget(self.addressBookButton,  0, 2)

      self.setLayout(self.signMessageLayout)
      self.verifySignatureButton.clicked.connect(self.verifySignature)
      self.clearFieldsButton.clicked.connect(self.clearFields)

   # To be implemented by child classes, returns the message and the
   # signature
   def getInputs(self):
      raise NotImplementedError

   def clearResult(self):
      self.lblSigResult.setText('')

   def verifySignature(self):
      self.clearResult()
      addrStr = self.addressLineEdit.text().strip()
      try:
         scrAddr = TheBridge.scriptUtils.getScrAddrForAddrStr(addrStr)
      except BridgeError:
         QtWidgets.QMessageBox.warning(self, self.tr('Invalid Address'),
            self.tr('Enter the address the message was signed with.'),
            QtWidgets.QMessageBox.Ok)
         return

      try:
         message, signature = self.getInputs()
         valid = TheBridge.utils.verifyMessage(
            scrAddr, message.encode('utf-8'), signature)
      except (BridgeError, SignedMessageError) as e:
         LOGWARN('failed to verify message signature: %s', str(e))
         valid = False

      if valid:
         self.displayVerifiedBox(addrStr, message)
      else:
         self.displayInvalidSignatureMessage()

   def clearFields(self):
      self.clearResult()
      self.addressLineEdit.setText('')

   def displayVerifiedBox(self, addrStr, message):
      # The user will be able to see the entire message
      # in the Message Signing/Verification dialog
      lines = [line[:60] + '...'*(len(line) > 60)
         for line in message.replace('\r\n', '\n').split('\n')]
      if len(lines) > 12:
         lines = lines[:12] + ['...']
      msg = '<br>'.join(html.escape(line) for line in lines)
      addr = html.escape(addrStr)

      MsgBoxCustom(MSGBOX.Good, self.tr('Verified!'), self.tr(
         'The owner of the following Bitcoin address...'
         '<br>'
         '<blockquote>'
         '<font face="Courier" size=4 color="#000060"><b>%s</b></font>'
         '</blockquote>'
         '<br>'
         '... has produced a <b><u>valid</u></b> signature for '
         'the following message:<br>'
         '<hr>'
         '<blockquote>'
         '<font face="Courier" color="#000060"><b>%s</b></font>'
         '</blockquote>'
         '<hr><br>'
         '<b>Please</b> make sure that the address above (%s...) matches the '
         'exact address you were expecting.  A valid signature is meaningless '
         'unless it is made '
         'from a recognized address!') % (addr, msg, addr[:10]))
      self.lblSigResult.setText(self.tr(
         '<font color="green">Valid Signature by %s</font>') % addr)

   def displayInvalidSignatureMessage(self):
      MsgBoxCustom(MSGBOX.Error, self.tr('Invalid Signature!'), \
                                 self.tr('The supplied signature <b>is not valid</b>!'))
      self.lblSigResult.setText(self.tr('<font color="red">Invalid Signature!</font>'))
      
class BareSignatureVerificationWidget(SignatureVerificationWidget):

   def __init__(self, parent=None, main=None):
      super(BareSignatureVerificationWidget, self).__init__(parent, main)
      # Create a message text box
      messageLabel = QtWidgets.QLabel(self.tr("Signed Message:"))
      self.messageTextEdit = QtWidgets.QTextEdit()
      self.messageTextEdit.setAcceptRichText(False)
      self.messageTextEdit.setStyleSheet("font: 9pt \"Courier\";")
      self.signMessageLayout.addWidget(messageLabel,          1, 0)
      self.signMessageLayout.addWidget(self.messageTextEdit,  1, 1)
      # Create a Signature display
      signatureLabel = QtWidgets.QLabel(self.tr('Signature:'))
      self.signatureTextEdit = QtWidgets.QTextEdit()
      self.signatureTextEdit.setStyleSheet("font: 9pt \"Courier\";")
      self.signMessageLayout.addWidget(signatureLabel,         2, 0)
      self.signMessageLayout.addWidget(self.signatureTextEdit,  2, 1)
      
   def getInputs(self):
      return (self.messageTextEdit.toPlainText(),
         decodeSignature(self.signatureTextEdit.toPlainText()))

   def clearFields(self):
      super(BareSignatureVerificationWidget, self).clearFields()
      self.messageTextEdit.setPlainText('')
      self.signatureTextEdit.setPlainText('')

class SignedMessageBlockVerificationWidget(SignatureVerificationWidget):

   def __init__(self, parent=None, main=None):
      super(SignedMessageBlockVerificationWidget, self).__init__(parent, main)
      # Create a Signature display
      signatureLabel = QtWidgets.QLabel(self.tr('Signed Message Block:'))
      self.signedMessageBlockTextEdit = QtWidgets.QTextEdit()
      self.signedMessageBlockTextEdit.setStyleSheet("font: 9pt \"Courier\";")
      self.signedMessageBlockTextEdit.setAcceptRichText(False)
      self.signMessageLayout.addWidget(signatureLabel,         1, 0)
      self.signMessageLayout.addWidget(self.signedMessageBlockTextEdit,  1, 1)

      # Create a message in Row 2
      messageLabel = QtWidgets.QLabel(self.tr("Message:"))
      self.messageTextEdit = QtWidgets.QTextEdit()
      self.messageTextEdit.setAcceptRichText(False)
      self.messageTextEdit.setReadOnly(True)
      self.messageTextEdit.setStyleSheet("font: 9pt \"Courier\"; background-color: #bbbbbb;")
      self.signMessageLayout.addWidget(messageLabel,          2, 0)
      self.signMessageLayout.addWidget(self.messageTextEdit,  2, 1, 1, 2)
      
      
   def clearResult(self):
      super(SignedMessageBlockVerificationWidget, self).clearResult()
      self.messageTextEdit.setPlainText('')

   def getInputs(self):
      signature, message = readBlock(
         self.signedMessageBlockTextEdit.toPlainText())
      return message, signature

   def displayVerifiedBox(self, addrStr, message):
      self.messageTextEdit.setPlainText(message)
      super(SignedMessageBlockVerificationWidget, self).displayVerifiedBox(
         addrStr, message)

   def clearFields(self):
      super(SignedMessageBlockVerificationWidget, self).clearFields()
      self.signedMessageBlockTextEdit.setPlainText('')
