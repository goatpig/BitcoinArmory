@0x98fa84da458428ed;

using Cxx = import "/capnp/c++.capnp";
$Cxx.namespace("Armory::Codec::Bridge");

using Types = import "Types.capnp";

################################################################################
## shared data structs
struct WalletBackup {
   enum Type {
      unknown     @0;

      legacy135A  @1;
      legacy135C  @2;

      armory200A  @3;
      armory200B  @4;
      armory200C  @5;
      armory200D  @6;

      bip39       @7;
   }

   rootClear   @0 : List(Text);
   chainClear  @1 : List(Text);

   rootEncr    @2 : List(Text);
   chainEncr   @3 : List(Text);

   spPass      @4 : Text;
   backupType  @5 : Type;
   backupId    @6 : Text; #for WO backups only
}

struct WalletData {
   struct AddressData {
      index             @0 : Int32;
      addrType          @1 : UInt32;
      isUsed            @2 : Bool;
      isChange          @3 : Bool;
      assetId           @4 : Data;
      hasPrivKey        @5 : Bool;

      prefixedHash      @6 : Types.Hash;
      publicKey         @7 : Data;
      precursorScript   @8 : Data;

      addressString     @9 : Text;
      rawScript         @10: Data;
   }

   struct Comment {
      key @0 : Data;
      val @1 : Text;
   }

   ##
   walletId             @0 : Types.WalletId;
   accountId            @1 : Types.AccountId;
   masterId             @15: Text;
   dbId                 @2 : Text;
   useCount             @3 : Int64;
   lookupCount          @4 : Int64;
   watchingOnly         @5 : Bool;
   addressTypes         @6 : List(UInt32);
   defaultAddressType   @7 : UInt32;
   usesEncryption       @8 : Bool;
   kdfMemReq            @9 : UInt32;
   path                 @14: Text;

   label                @10: Text;
   desc                 @11: Text;

   addressData          @12: List(AddressData);
   comments             @13: List(Comment);

   accountName          @16: Text;
   seedTypeName         @17: Text;
   derivationScheme     @18: Text;
}

struct WalletImportPreview {
   walletId             @0 : Text;
   label                @1 : Text;
   description          @2 : Text;
   watchingOnly         @3 : Bool;
   encrypted            @4 : Bool;
   timestamp            @5 : UInt64;
   highestUsedIndex     @6 : Int64;
   addressCount         @7 : UInt32;
   seedVersion          @8 : Text;
   kdfMem               @9 : UInt32;

   union {
      unset             @10: Void;

      legacy            @11: Void;
      locked            @12: Void;
      ready             @13: Void;
   }
}

struct UTXO {
   output   @0 : Types.Output;
   scrAddr  @1 : Types.ScrAddr;
}

struct Peer {
   key         @0 : Text; #base64 blob
   names       @1 : List(Text); #ip:port or domain:port
   label       @2 : Text; #human readable label for the key
}

struct WalletIdentifier {
   walletId @0    : Types.WalletId;
   accountId @1   : Types.AccountId;
}

################################################################################
## Notifications
struct Notification {
   ## a broadcast that failed, from ArmoryDB
   struct BroadcastError {
      txHash   @0 : Types.Hash;
      code     @1 : Int32;
      message  @2 : Text;
   }

   union {
      unset                @0 : Void;
      ready                @1 : Types.Height;
      setupDone            @2 : Void;
      registerDone         @3 : Void;
      refresh              @4 : List(Text);
      updateWalletFilters  @5 : Void;
      newBlock             @6 : Types.Height;
      disconnected         @7 : Void;
      scanProgress         @8 : Types.ScanProgress;
      nodeStatus           @9 : Types.NodeStatus;
      zeroConfs            @10: Types.TxLedger;
      error                @11: Text;
      invalidatedZcs       @12: List(Types.Hash);
      broadcastError       @13: BroadcastError;

      #sent in place of disconnected when the bridge drops the db
      #connection after failing to update the wallets state
      bdvDropped           @14: Void;
   }
}

################################################################################
## server prompts to client
struct Prompt
{
   ## Wallet creation progress notifs
   struct WalletProgress {
      union {
         unset          @0 : Void;

         createFile     @1 : Text;
         initFile       @2 : Types.WalletId;
         readFile       @3 : Types.WalletId;
         createAccount  @4 : Text;

         extendChain : group {
            total       @5 : UInt32;
            current     @6 : UInt32;
         }
      }
   }

   ## Wallet creation prompts
   struct SetPassphraseRequest {
      union {
         unset       @0 : Void;
         privatePass @1 : Void;
         controlPass @2 : Void;
      }
   }

   ## RestoreWallet prompts
   struct RestorePrompt {
      struct WalletMeta {
         walletId          @0 : Text;
         backupType        @1 : WalletBackup.Type;
      }

      struct ChecksumResult {
         lineId            @0 : UInt32;
         value             @1 : Int32;
      }

      union {
         unset             @0 : Void;
         checkWalletId     @1 : WalletMeta;
         decryptError      @2 : Void;
         failure           @3 : Text; #error verbose
         typeError         @4 : Text;
         checksumError     @5 : List(ChecksumResult);
         checksumMismatch  @6 : List(ChecksumResult);
      }
   }

   ## db/node automation
   enum AutomationProgress {
      spawnNode      @0;
      spawnDb        @1;
      connectToDb    @2;
      shutdownDb     @3;
      shutdownNode   @4;
      done           @5;
   }

   ## struct body
   id                @0 : Types.PromptId;
   replyId           @1 : UInt32;

   union {
      unset          @2 : Void;
      unlockRequest  @3 : List(Text);
      setPassphrase  @4 : SetPassphraseRequest;
      restore        @5 : RestorePrompt;
      walletProgress @6 : WalletProgress;
      presentPubkey  @7 : Text; #hexit public key
      automation     @8 : AutomationProgress;
      cleanup        @9 : Void;
   }
}

struct PromptReply {
   enum RestoreMode {
      overwrite      @0;
      merge          @1;
   }

   struct SetPassphraseReply {
      passphrase        @0 : Text;
      union {
         kdfTargetMs    @1 : UInt32;
         kdfTargetMB    @2 : UInt32;
         reuseKdf       @3 : Bool;
      }
   }

   success           @0 : Bool;
   replyId           @1 : UInt32;

   union {
      unlockRequest  @2 : Text;
      restore        @3 : RestoreMode;
      setPassphrase  @4 : SetPassphraseReply;
      presentPubkey  @5 : Void;
   }
}

################################################################################
## DB Setup
struct DbSetupRequest {
   struct IpRequest {
      ip                @0 : Text;
      port              @1 : UInt16;
      promptId          @2 : Text;
   }

   struct PeersRequest {
      struct LabelRequest {
         key            @0 : Text; #base64 blob
         label          @1 : Text;
      }

      union {
         unset          @0 : Void;

         loadPeersDb    @1 : Types.PromptId;
         listPeers      @2 : Void;
         addPeer        @3 : Peer;
         removePeer     @4 : Text; #remove by key
         setLabel       @5 : LabelRequest;
      }
   }

   struct SatoshiRequest {
      union {
         unset          @0 : Void;
         findDir        @1 : Void;
         findBin        @2 : Void;
         validateDir    @3 : Text;
         validateBin    @4 : Text;
      }
   }

   struct AutomationContext
   {
      enum DbInitMode {
         resume         @0;
         rescan         @1;
         rebuild        @2;
      }

      satoshiDir        @0 : Text;
      satoshiBin        @1 : Text;
      dbDir             @2 : Text;

      union {
         noAutomation   @3 : Void;
         automateDb     @4 : Void;
         automateNode   @5 : Void;
      }

      #how the automated ArmoryDB starts
      dbInitMode        @6 : DbInitMode;
      clearMempool      @7 : Bool;
   }

   union {
      unset                      @0 : Void;

      #peers
      peersHelper                @1 : PeersRequest;

      #node
      satoshiHelper              @2 : SatoshiRequest;

      #binary automations
      initAutomationContext      @3 : AutomationContext;
      runAutomationContext       @4 : Types.PromptId;
      cleanupAutomationContext   @5 : Types.PromptId;

      #db connection
      connectToIp                @6 : IpRequest;
      connectToPeer              @7 : Text; #peer key
      beginDbSession             @8 : Void;
   }
}

struct DbSetupReply {
   struct PeerData {
      peer           @0 : Peer;
      oneWay         @1 : Bool;
   }

   struct SatoshiReply {
      struct SatoshiDatadirState {
         path        @0 : Text;
         chainSizeGB @1 : UInt32;
         pruned      @2 : Bool;
      }

      struct SatoshiBinaryState {
         path        @0: Text;
         version     @1: Text;
      }

      union {
         unset       @0 : Void;

         findDir     @1 : Text;
         findBin     @2 : Text;
         validateDir @3 : SatoshiDatadirState;
         validateBin @4 : SatoshiBinaryState;
      }
   }

   union {
      unset          @0 : Void;

      listPeers      @1 : List(PeerData);
      satoshiHelper  @2 : SatoshiReply;
   }
}

################################################################################
## Blockchain Service
struct BlockchainServiceRequest {
   struct RegisterWallet {
      walletId    @0 : Types.WalletId;
      accountId   @1 : Types.AccountId;
      isNew       @2 : Bool;
   }

   struct BroadcastRequest {
      rawTxs      @0 : List(Data);

      union {
         viaP2p   @1 : Void;
         viaRpc   @2 : Void;
      }
   }

   union {
      unset                         @0 : Void;

      getNodeStatus                 @1 : Void;
      registerWallets               @2 : Void;

      registerWallet                @3 : RegisterWallet;
      broadcastTx                   @4 : BroadcastRequest;
      getFeeSchedule                @5 : Text;
   }
}

struct BlockchainServiceReply {
   # reply
   union {
      unset                         @0 : Void;

      getNodeStatus                 @1 : Types.NodeStatus;
      getFeeSchedule                @2 : List(Types.FeeSchedule);
   }
}

################################################################################
## WalletManager
struct WalletManagerRequest {
   struct StageWalletStruct {
      walletId    @0 : Types.WalletId;
      stage       @1 : Bool;
   }

   struct UnlockRequest {
      walletPath  @0 : Text;
      promptId    @1 : Text;
   }

   struct MigrateRequest {
      walletPath  @0 : Text;
      promptId    @1 : Text;
   }

   union {
      unset                   @0 : Void;

      #list wallets in datadir
      listWallets             @1 : Void;

      #migrate a legacy armory .wallet file to the new format
      migrateWallet           @2 : MigrateRequest;

      #public data in wallets with an encrypted control header cannot
      #be read, it needs unlocked first
      unlockControlHeader     @3 : UnlockRequest;

      #flag wallet to be loaded or not
      stageWallet             @4 : StageWalletStruct;

      #load staged wallets
      loadWallets             @5 : Void;

      unloadWallet            @6 : Types.WalletId;
      deleteWallet            @7 : Types.WalletId;

      getMainLedgerDelegateId @8 : Void;
      updateMainLedgerFilter  @9 : List(WalletIdentifier);

      #served from the txio cache, which asks the db for what it misses
      getTxsByHash            @10 : List(Types.Hash);

      #served from the headers in the txio cache
      getBlockTimeByHeight    @11 : UInt32;
   }
}

struct WalletManagerReply {
   enum WalletLoadState {
      unknown     @0;
      legacy      @1;
      encrypted   @2;
      ready       @3;

      #Internal state, marks wallets that have been loaded via loadWallets
      #A loaded wallet will not appear in listWallets again.
      loaded      @4;
   }

   struct WalletFileData {
      state          @0 : WalletLoadState;
      path           @1 : Text;
      walletId       @2 : Text;
      accountIds     @3 : List(Text);
      staged         @4 : Bool;
      watchingOnly   @5 : Bool;

      union {
         undefined   @6 : Void;
         legacy      @7 : WalletImportPreview;
      }
   }

   struct TxData {
      height      @0 : Types.Height;
      txIndex     @1 : UInt32;
      timestamp   @2 : UInt32;
      hash        @3 : Types.Hash;
      body        @4 : Types.Tx;
   }

   union {
      unset                   @0 : Void;
      listWallets             @1 : List(WalletFileData);
      migrateWallet           @2 : Types.WalletId;
      loadWallets             @3 : List(WalletData);
      getMainLedgerDelegateId @4 : Types.DelegateId;
      getTxsByHash            @5 : List(TxData);
      getBlockTimeByHeight    @6 : UInt32;
   }
}

################################################################################
## Wallet
struct WalletRequest {
   struct AddressRequest {
      type           @0 : UInt32;
      union {
         new         @1 : Void;
         change      @2 : Void;
         peekChange  @3 : Void;
      }
   }

   struct ExtendAddressPool {
      count          @0 : UInt32;
      promptId       @1 : Types.PromptId;
      isNew          @2 : Bool;
   }

   struct BackupStringStruct {
      union {
         #requires a callback id to unlock private root
         private  @0 : Types.PromptId;

         #nothing to provide when creating a public root backup
         public   @1 : Void;
      }
   }

   struct ChangePassphraseRequest {
      promptId       @0 : Types.PromptId;
      union {
         private     @1 : Void;
         control     @2 : Void;
      }
   }

   struct SetAddressTypeFor {
      assetId        @0 : Data;
      addressType    @1 : UInt32;
   }

   struct OutputRequest {
      union {
         value       @0 : Types.CoinAmount;
         zc          @1 : Void;
         rbf         @2 : Void;
      }
   }

   struct SetComment {
      key            @0 : Text;
      comment        @1 : Text;
   }

   struct SetLabels {
      title          @0 : Text;
      description    @1 : Text;
   }

   struct ExportKeyRequest {
      union {
         publicDataOnly @0 : Void;
         withPrivateKeys @1 : Types.PromptId;
      }
   }

   struct SignMessage {
      scrAddr        @0 : Types.ScrAddr;
      message        @1 : Data;
      promptId       @2 : Types.PromptId;
   }

   walletId                         @0 : Types.WalletId;
   accountId                        @1 : Types.AccountId;
   union {
      unset                         @2 : Void;

      getAddress                    @3 : AddressRequest;
      extendAddressPool             @4 : ExtendAddressPool;

      createBackupString            @5 : BackupStringStruct;
      changePassphrase              @6 : ChangePassphraseRequest;
      getAccountIds                 @7 : Void;
      getData                       @8 : Void;

      getAddrCombinedList           @9: Void;
      setAddressTypeFor             @10: SetAddressTypeFor;

      getLedgerDelegateId           @11: Void;
      getLedgerDelegateIdForScrAddr @12: Types.ScrAddr;
      getBalanceAndCount            @13: Void;

      setupNewCoinSelectionInstance @14: Types.Height;
      getUtxos                      @15: OutputRequest;

      createAddressBook             @16: Void;
      setComment                    @17: SetComment;
      setLabels                     @18: SetLabels;

      getUnlockTime                 @19: Void;
      forkWatchingOnly              @20: Types.PromptId;
      hasImports                    @21: Void;
      exportKeys                    @22: ExportKeyRequest;
      signMessage                   @23: SignMessage;
   }
}

struct WalletReply {
   # Address Balance
   struct AddressBalanceData {
      scrAddr  @0 : Types.ScrAddr;
      balances @1 : Types.BalanceAndCount;
   }

   struct AddressAndBalanceData {
      balances       @0 : List(AddressBalanceData);
      updatedAssets  @1 : List(WalletData.AddressData);
   }

   struct ExportedPrivateKey {
      assetId        @0 : Data;
      privKey        @1 : Data;
      publicKey      @2 : Data;
      addressString  @3 : Text;
      addrType       @4 : UInt32;
      index          @5 : Int32;
      accountId      @6 : Text;
      isUsed         @7 : Bool;
      chainRole      @8 : Text;
   }

   # reply
   union {
      unset                         @0 : Void;

      getAddress                    @1 : WalletData.AddressData;
      getHighestUsedIndex           @2 : Int32;

      createBackupString            @3 : WalletBackup;
      getAccountIds                 @4 : List(Types.AccountId);
      getData                       @5 : WalletData;

      getAddrCombinedList           @6 : AddressAndBalanceData;
      setAddressTypeFor             @7 : WalletData.AddressData;

      getLedgerDelegateId           @8 : Types.DelegateId;
      getLedgerDelegateIdForScrAddr @9 : Types.DelegateId;
      getBalanceAndCount            @10: Types.BalanceAndCount;

      setupNewCoinSelectionInstance @11: Types.CoinSelectionId;
      getUtxos                      @12: List(UTXO);

      createAddressBook             @13: Types.AddressBook;
      getUnlockTime                 @14: UInt32; #unlock time in ms
      forkWatchingOnly              @15: Text; #path to new WO wallet
      hasImports                    @16: Bool;
      # privKey is empty for public-only export.
      exportKeys                    @17: List(ExportedPrivateKey);
      signMessage                   @18: Data; #65 bytes recoverable sig
   }
}

################################################################################
## Coin Selection
struct CoinSelectionRequest {
   struct SetRecipient {
      address  @0 : Text;
      value    @1 : UInt64;
      id       @2 : UInt32;
   }

   struct SelectUTXOs {
      flags       @0 : UInt32;
      union {
         flatFee  @1 : UInt64;
         feeByte  @2 : Float32;
      }
   }

   struct CustomUtxoList {
      utxos       @0 : List(Types.Output);
      flags       @1 : UInt32;
      union {
         flatFee  @2 : UInt64;
         feeByte  @3 : Float32;
      }
   }

   struct FeeForMaxVal {
      utxos    @0 : List(Types.Output);
      feeByte  @1 : Float32;
   }

   id                         @0 : Types.CoinSelectionId;
   union {
      unset                   @1 : Void;

      cleanup                 @2 : Void;
      reset                   @3 : Void;

      setRecipient            @4 : SetRecipient;
      selectUtxos             @5 : SelectUTXOs;

      getUtxoSelection        @6 : Void;
      getFlatFee              @7 : Void;
      getFeeByte              @8 : Void;
      getSizeEstimate         @9 : Void;

      processCustomUtxoList   @10: CustomUtxoList;
      getFeeForMaxVal         @11: FeeForMaxVal;
   }
}

struct CoinSelectionReply {
   union {
      unset             @0 : Void;

      getUtxoSelection  @1 : List(UTXO);
      getFlatFee        @2 : Types.CoinAmount;
      getFeeByte        @3 : Float32;
      getSizeEstimate   @4 : UInt32;
      getFeeForMaxVal   @5 : Types.CoinAmount;
   }
}

################################################################################
## Signer
struct SignerRequest {
   struct AddSpenderByOutpoint {
      hash     @0 : Types.Hash;
      txOutId  @1 : UInt16;
      sequence @2 : UInt32;
   }

   struct PopulateUtxo {
      hash     @0 : Types.Hash;
      script   @1 : Data;
      txOutId  @2 : UInt16;
      value    @3 : Types.CoinAmount;
   }

   struct AddRecipient{
      script   @0 : Data;
      value    @1 : Types.CoinAmount;
   }

   struct SignTx {
      walletId    @0 : Types.WalletId;
      promptId    @1 : Text;
   }

   id                         @0 : Types.SignerId;
   union {
      unset                   @1 : Void;

      getNew                  @2 : Void;
      cleanup                 @3 : Void;

      setVersion              @4 : UInt32;
      setLockTime             @5 : UInt32;

      addSpenderByOutpoint    @6 : AddSpenderByOutpoint;
      populateUtxo            @7 : PopulateUtxo;
      addRecipient            @8 : AddRecipient;

      toTxSigCollect          @9 : UInt32;
      fromTxSigCollect        @10: Text;

      signTx                  @11: SignTx;
      getSignedTx             @12: Void;
      getUnsignedTx           @13: Void;
      getSignedStateForInput  @14: UInt32;

      resolve                 @15: Types.WalletId;
      addSupportingTx         @16: Data;

      fromType                @17: Void;
      canLegacySerialize      @18: Void;
   }
}

struct SignerReply {
   struct InputSignedState {
      struct PubKeySignatureState {
         pubKey   @0 : Data;
         hasSig   @1 : Bool;
      }

      isValid     @0 : Bool;
      mCount      @1 : UInt32;
      nCount      @2 : UInt32;

      sigCount    @3 : UInt32;
      signStates  @4 : List(PubKeySignatureState);
   }

   union {
      unset                   @0 : Void;

      getNew                  @1 : Types.SignerId;
      toTxSigCollect          @2 : Text;
      getSignedTx             @3 : Data;
      getUnsignedTx           @4 : Data;
      getSignedStateForInput  @5 : InputSignedState;
      fromType                @6 : UInt32;
      canLegacySerialize      @7 : Bool;
   }
}

################################################################################
## Utils
struct UtilsRequest {
   enum WalletType {
      legacy            @0;
      structuredBip32   @1;
      rawBip32          @2;
   }

   struct CreateWalletStruct {
      promptId          @0 : Text;
      walletType        @1 : WalletType;
      lookup            @2 : UInt32;
      extraEntropy      @3 : Data;

      label             @4 : Text;
      description       @5 : Text;
   }

   struct RestoreWalletStruct {
      root              @0 : List(Text);
      chaincode         @1 : List(Text);
      backupId          @2 : Text;
      spPass            @3 : Text;
      promptId          @4 : Text;
   }

   struct VerifyMessage {
      scrAddr           @0 : Types.ScrAddr;
      message           @1 : Data;
      signature         @2 : Data;
   }

   union {
      unset                @0 : Void;

      generateRandomHex    @1 : UInt32;
      getHash160           @2 : Data;
      getNameForAddrType   @3 : Int32;
      createWallet         @4 : CreateWalletStruct;
      restoreWallet        @5 : RestoreWalletStruct;
      importWallet         @6 : Text;
      verifyMessage        @7 : VerifyMessage;
   }
}

struct UtilsReply {
   union {
      unset                @0 : Void;

      generateRandomHex    @1 : Text;
      getHash160           @2 : Types.Hash;
      getNameForAddrType   @3 : Text;
      createWallet         @4 : Types.WalletId;
      importWallet         @5 : WalletImportPreview;
      verifyMessage        @6 : Bool;
   }
}

################################################################################
## Script Utils
struct ScriptUtilsRequest {
   script                        @0 : Data;

   union {
      unset                      @1 : Void;

      getTxInScriptType          @2 : Types.Hash;
      getTxOutScriptType         @3 : Void;
      getScrAddrForScript        @4 : Void;
      getLastPushDataInScript    @5 : Void;
      getTxOutScriptForScrAddr   @6 : Void;
      getAddrStrForScrAddr       @7 : Void;
      getScrAddrForAddrStr       @8 : Text;
   }
}

struct ScriptUtilsReply {
   union {
      unset                      @0 : Void;

      getTxInScriptType          @1 : UInt32;
      getTxOutScriptType         @2 : UInt32;
      getScrAddrForScript        @3 : Types.ScrAddr;
      getLastPushDataInScript    @4 : Data;
      getTxOutScriptForScrAddr   @5 : Data;
      getAddrStrForScrAddr       @6 : Text;
      getScrAddrForAddrStr       @7 : Types.ScrAddr;
   }
}

################################################################################
## Ledger Delegates
struct LedgerDelegateRequest {
   id                @0 : Types.DelegateId;

   union {
      unset          @1 : Void;

      getPageCount   @2 : Void;
      getPages       @3 : Types.PageRequest;
   }
}

struct LedgerDelegateReply {
   union {
      unset          @0 : Void;

      getPageCount   @1 : UInt32;
      getPages       @2 : List(Types.TxLedger);
   }
}

################################################################################
## top level RPC API
struct ToBridge {
   referenceId       @0 : UInt64;

   # method
   union {
      unset          @1 : Void;

      setup          @2 : DbSetupRequest;
      service        @3 : BlockchainServiceRequest;
      walletManager  @4 : WalletManagerRequest;
      wallet         @5 : WalletRequest;
      coinSelection  @6 : CoinSelectionRequest;
      signer         @7 : SignerRequest;
      utils          @8 : UtilsRequest;
      scriptUtils    @9 : ScriptUtilsRequest;
      delegate       @10: LedgerDelegateRequest;
      prompt         @11: PromptReply;
   }
}

struct RpcReply {
   success           @0 : Bool;
   referenceId       @1 : UInt64;
   error             @2 : Text;

   # replyPayload
   union {
      unset          @3 : Void;

      setup          @4 : DbSetupReply;
      service        @5 : BlockchainServiceReply;
      walletManager  @6 : WalletManagerReply;
      wallet         @7 : WalletReply;
      coinSelection  @8 : CoinSelectionReply;
      signer         @9 : SignerReply;
      utils          @10: UtilsReply;
      scriptUtils    @11: ScriptUtilsReply;
      delegate       @12: LedgerDelegateReply;
   }
}

struct FromBridge {
   union {
      unset          @0 : Void;

      reply          @1 : RpcReply;
      notification   @2 : Notification;
      prompt         @3 : Prompt;
   }
}
