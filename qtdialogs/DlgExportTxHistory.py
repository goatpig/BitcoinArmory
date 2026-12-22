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

import csv

from qtpy import QtWidgets

from armoryengine.AddressUtils import script_to_scrAddr
from armoryengine.Transaction import getTxsByHash
from armoryengine.BDM import TheBDM
from armoryengine.ArmoryUtils import coin2str, unixTimeToFormatStr, \
   LOGEXCEPT, RightNow, binary_to_hex, BIGENDIAN, FORMAT_SYMBOLS, \
   DEFAULT_DATE_FORMAT
from armoryengine.WalletUtils import WalletTypes, determineWalletType

from qtdialogs.qtdefines import QRichLabel, HLINE, STRETCH, \
   makeHorizFrame, createToolTipWidget
from qtdialogs.ArmoryDialog import ArmoryDialog


################################################################################
class DlgExportTxHistory(ArmoryDialog):
   def __init__(self, parent=None, main=None):
      super(DlgExportTxHistory, self).__init__(parent, main)

      # Lists the wallets of each choice
      wallets = [self.main.wallets.get(dbId)
         for dbId in self.main.wallets.getWalletIdList()]
      mine, offline, others = [], [], []
      for wlt in wallets:
         wltType = determineWalletType(wlt)
         if wltType == WalletTypes.WatchOnly:
            others.append(wlt)
            continue
         mine.append(wlt)
         if wltType == WalletTypes.Offline:
            offline.append(wlt)

      self.cmbWltSelect = QtWidgets.QComboBox()
      self.cmbWltSelect.addItem(self.tr('My Wallets'), mine)
      self.cmbWltSelect.addItem(self.tr('Offline Wallets'), offline)
      self.cmbWltSelect.addItem(self.tr('Other Wallets'), others)
      self.cmbWltSelect.insertSeparator(self.cmbWltSelect.count())
      self.cmbWltSelect.addItem(self.tr('All Wallets'), wallets)
      self.cmbWltSelect.insertSeparator(self.cmbWltSelect.count())
      for wlt in wallets:
         self.cmbWltSelect.addItem(wlt.getDisplayStr(), [wlt])

      self.cmbSortSelect = QtWidgets.QComboBox()
      self.cmbSortSelect.clear()
      self.cmbSortSelect.addItem(self.tr('Date (newest first)'))
      self.cmbSortSelect.addItem(self.tr('Date (oldest first)'))


      self.cmbFileFormat = QtWidgets.QComboBox()
      self.cmbFileFormat.clear()
      self.cmbFileFormat.addItem(self.tr('Comma-Separated Values (*.csv)'))


      fmt = self.main.getPreferredDateFormat()
      ttipStr = self.tr('Use any of the following symbols:<br>')
      fmtSymbols = [x[0] + ' = ' + x[1] for x in FORMAT_SYMBOLS]
      ttipStr += '<br>'.join(fmtSymbols)

      self.edtDateFormat = QtWidgets.QLineEdit()
      self.edtDateFormat.setText(fmt)
      self.ttipFormatDescr = createToolTipWidget(ttipStr)

      self.lblDateExample = QRichLabel('', doWrap=False)
      self.edtDateFormat.textEdited.connect(self.doExampleDate)
      self.doExampleDate()
      self.btnResetFormat = QtWidgets.QPushButton(self.tr("Reset to Default"))

      def doReset():
         self.edtDateFormat.setText(DEFAULT_DATE_FORMAT)
         self.doExampleDate()
      self.btnResetFormat.clicked.connect(doReset)


      # Add the usual buttons
      self.btnCancel = QtWidgets.QPushButton(self.tr("Cancel"))
      self.btnAccept = QtWidgets.QPushButton(self.tr("Export"))
      self.btnCancel.clicked.connect(self.reject)
      self.btnAccept.clicked.connect(self.accept)
      btnBox = makeHorizFrame([STRETCH, self.btnCancel, self.btnAccept])


      dlgLayout = QtWidgets.QGridLayout()

      i = 0
      dlgLayout.addWidget(QRichLabel(self.tr('Export Format:')), i, 0)
      dlgLayout.addWidget(self.cmbFileFormat, i, 1)

      i += 1
      dlgLayout.addWidget(HLINE(), i, 0, 1, 2)

      i += 1
      dlgLayout.addWidget(QRichLabel(self.tr('Wallet(s) to export:')), i, 0)
      dlgLayout.addWidget(self.cmbWltSelect, i, 1)

      i += 1
      dlgLayout.addWidget(HLINE(), i, 0, 1, 2)

      i += 1
      dlgLayout.addWidget(QRichLabel(self.tr('Sort Table:')), i, 0)
      dlgLayout.addWidget(self.cmbSortSelect, i, 1)
      i += 1
      dlgLayout.addWidget(HLINE(), i, 0, 1, 2)

      i += 1
      dlgLayout.addWidget(QRichLabel(self.tr('Date Format:')), i, 0)
      fmtfrm = makeHorizFrame([self.lblDateExample, STRETCH, self.ttipFormatDescr])
      dlgLayout.addWidget(fmtfrm, i, 1)

      i += 1
      dlgLayout.addWidget(self.btnResetFormat, i, 0)
      dlgLayout.addWidget(self.edtDateFormat, i, 1)

      i += 1
      dlgLayout.addWidget(HLINE(), i, 0, 1, 2)

      i += 1
      dlgLayout.addWidget(HLINE(), i, 0, 1, 2)

      i += 1
      dlgLayout.addWidget(btnBox, i, 0, 1, 2)

      self.setLayout(dlgLayout)


   #############################################################################
   def doExampleDate(self, qstr=None):
      fmtstr = str(self.edtDateFormat.text())
      try:
         exampleDateStr = unixTimeToFormatStr(1030501970, fmtstr)
         self.lblDateExample.setText(self.tr('Example: %s' % exampleDateStr))
         self.isValidFormat = True
      except:
         self.lblDateExample.setText(self.tr('Example: [[invalid date format]]'))
         self.isValidFormat = False

   #############################################################################
   def accept(self):
      if self.createFile_CSV():
         super(DlgExportTxHistory, self).accept()


   #############################################################################
   def createFile_CSV(self):
      if not self.isValidFormat:
         QtWidgets.QMessageBox.warning(self, self.tr('Invalid date format'), \
            self.tr('Cannot create CSV without a valid format for transaction '
            'dates and times'), QtWidgets.QMessageBox.Ok)
         return False

      #prepare csv file
      wltSelectStr = self.cmbWltSelect.currentText()
      wltSelectStr = ''.join(
         c if c.isalnum() else '_' for c in wltSelectStr)
      timestampStr = unixTimeToFormatStr(RightNow(), '%Y%m%d_%H%M')
      fullpath = self.main.getFileSave('Save CSV File',
         ['Comma-Separated Values (*.csv)'],
         f'ArmoryTxHistory_{wltSelectStr}_{timestampStr}.csv')
      if not fullpath:
         return False

      try:
         rows = self.getRows()
         with open(fullpath, 'w', newline='', encoding='utf-8-sig') as f:
            csv.writer(f).writerows(rows)
      except Exception as e:
         LOGEXCEPT('Failed to export the transaction history')
         QtWidgets.QMessageBox.warning(self, self.tr('Export Failed'),
            self.tr('The transaction history could not be exported:') +
            f' {e}', QtWidgets.QMessageBox.Ok)
         return False
      return True

   #############################################################################
   def getSpentOutputs(self, txHashes):
      # The outputs spent by each tx, and its fee. The db can miss the parents
      # that have nothing to do with the wallets: their outputs are left out,
      # and the fee is None
      result = {}
      txHashes = list(txHashes)
      for i in range(0, len(txHashes), 100):
         batch = txHashes[i:i+100]
         txs = getTxsByHash(batch)
         if any(txHash not in txs for txHash in batch):
            raise Exception('missing transactions')
         parents = getTxsByHash(list({txIn.getOutPoint().txHash
            for tx in txs.values() for txIn in tx.pytx.inputs}))
         for txHash, tx in txs.items():
            outPoints = [txIn.getOutPoint() for txIn in tx.pytx.inputs]
            spent = [parents[op.txHash].pytx.outputs[op.txOutIndex]
               for op in outPoints if op.txHash in parents]
            fee = None
            if len(spent) == len(outPoints):
               fee = sum(txOut.getValue() for txOut in spent) - \
                  sum(txOut.getValue() for txOut in tx.pytx.outputs)
            result[txHash] = (spent, fee)
      return result

   #############################################################################
   def getRows(self):
      wallets = self.cmbWltSelect.currentData()

      def getFunds(balType):
         funds = sum(wlt.getBalance(balType) for wlt in wallets)
         return coin2str(funds, maxZeros=0).strip()

      rows = [
         [self.tr('Export Date: %s') % unixTimeToFormatStr(RightNow())],
         [self.tr('Total Funds: %s') % getFunds('Total')],
         [self.tr('Spendable Funds: %s') % getFunds('Spendable')],
         [self.tr('Unconfirmed Funds: %s') % getFunds('Unconfirmed')],
         [],
         [self.tr('Included Wallets:')]]
      rows += [[wlt.walletId, wlt.labelName] for wlt in wallets]
      rows += [[], [self.tr('Date'), self.tr('Transaction ID'),
         self.tr('Number of Confirmations'), self.tr('Wallet ID'),
         self.tr('Wallet Name'), self.tr('Credit'), self.tr('Debit'),
         self.tr('Fee (paid by this wallet)'), self.tr('Wallet Balance'),
         self.tr('Total Balance'), self.tr('Label')]]

      # Oldest first, to compute the balances after each transaction. Those
      # without a block yet come last
      history = [(wlt, le) for wlt in wallets
         for le in reversed(wlt.getHistory())]
      history.sort(key=lambda entry: (entry[1].txHeight, entry[1].txOutIndex))
      spentOutputs = self.getSpentOutputs({bytes(le.txHash)
         for _, le in history if le.balance < 0 or le.isSTS})

      dateFmt = self.edtDateFormat.text()
      topHeight = TheBDM.getTopBlockHeight()
      wltBalances = {wlt.dbId: 0 for wlt in wallets}
      scrAddrs = {} # by script, to ask the bridge only once for each
      txRows = []
      for wlt, le in history:
         credit, debit, fee = '', '', ''
         change = le.balance
         spent, txFee = spentOutputs.get(bytes(le.txHash), ([], None))
         if txFee is not None and (le.balance < 0 or le.isSTS):
            fee = coin2str(txFee).strip()
         if le.isSTS:
            # The amount is what came back to the wallet, all outputs are its
            # own. Usually only the fee left, unless it shared the inputs
            credit = f'{coin2str(le.balance).strip()} (STS)'
            ownAddrs = {bytes(scrAddr) for scrAddr in le.scrAddrs}
            for txOut in spent:
               script = txOut.getScript()
               if script not in scrAddrs:
                  scrAddrs[script] = script_to_scrAddr(script)
               if scrAddrs[script] in ownAddrs:
                  change -= txOut.getValue()
         elif le.balance < 0:
            debit = coin2str(-le.balance).strip()
         else:
            credit = coin2str(le.balance).strip()
         wltBalances[wlt.dbId] += change

         nConf = 0
         if le.txHeight < 0xffffffff:
            nConf = topHeight - le.txHeight + 1

         txRows.append([unixTimeToFormatStr(le.txTime, dateFmt),
            binary_to_hex(le.txHash, BIGENDIAN), nConf, wlt.walletId,
            wlt.labelName, credit, debit, fee,
            coin2str(wltBalances[wlt.dbId]).strip(),
            coin2str(sum(wltBalances.values())).strip(),
            wlt.getCommentForLE(le)])

      if self.cmbSortSelect.currentIndex() == 0:
         txRows.reverse()
      return rows + txRows
