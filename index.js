const express = require("express");
const { PublicKey, Transaction } = require("@solana/web3.js");
const nacl = require("tweetnacl");
const bs58 = require("bs58").default;
const crypto = require("crypto");

// ============================================================================
// Constants
// ============================================================================

const SYSTEM_PROGRAM_ID = "11111111111111111111111111111111";
const TOKEN_PROGRAM_ID = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
const ATA_PROGRAM_ID = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL";
const SYSVAR_RENT_ID = "SysvarRent111111111111111111111111111111111";

// ============================================================================
// Ledger State
// ============================================================================

class Ledger {
  constructor() {
    this.accounts = new Map(); // pubkey (base58) -> Account
    this.slot = 0;
    this.blockHeight = 0;
    this.blockhashes = new Set();
    this.signatures = new Map(); // signature -> { slot, err }
    this.generateNewBlockhash();
  }

  generateNewBlockhash() {
    const hash = crypto.randomBytes(32);
    const encoded = bs58.encode(hash);
    this.blockhashes.add(encoded);
    this.currentBlockhash = encoded;
    this.lastValidBlockHeight = this.blockHeight + 150;
    return encoded;
  }

  getAccount(pubkey) {
    return this.accounts.get(pubkey) || null;
  }

  getOrCreateAccount(pubkey) {
    if (!this.accounts.has(pubkey)) {
      this.accounts.set(pubkey, {
        lamports: 0,
        owner: SYSTEM_PROGRAM_ID,
        data: Buffer.alloc(0),
        executable: false,
      });
    }
    return this.accounts.get(pubkey);
  }

  setAccount(pubkey, account) {
    this.accounts.set(pubkey, account);
  }

  deleteAccount(pubkey) {
    this.accounts.delete(pubkey);
  }

  recordSignature(sig, err) {
    this.signatures.set(sig, { slot: this.slot, err });
  }

  getRentExemptMinimum(dataSize) {
    return (dataSize + 128) * 2;
  }

  incrementSlot() {
    this.slot++;
    this.blockHeight++;
  }
}

const ledger = new Ledger();

// ============================================================================
// Program Implementations
// ============================================================================

function executeSystemProgram(ix, accounts, signers) {
  const data = ix.data;
  if (data.length < 4)
    throw new Error("System program: invalid instruction data");

  const discriminator = data.readUInt32LE(0);

  switch (discriminator) {
    case 0: {
      // CreateAccount
      if (data.length < 4 + 8 + 8 + 32)
        throw new Error("CreateAccount: invalid data length");
      if (accounts.length < 2)
        throw new Error("CreateAccount: need at least 2 accounts");

      const lamports = readU64LE(data, 4);
      const space = readU64LE(data, 12);
      const ownerPubkey = new PublicKey(data.slice(20, 52)).toBase58();

      const payerKey = accounts[0].toBase58();
      const newAccountKey = accounts[1].toBase58();

      if (!signers.has(payerKey))
        throw new Error("CreateAccount: payer must be a signer");
      if (!signers.has(newAccountKey))
        throw new Error("CreateAccount: new account must be a signer");

      const existingAccount = ledger.getAccount(newAccountKey);
      if (
        existingAccount &&
        (existingAccount.lamports > 0 || existingAccount.data.length > 0)
      ) {
        throw new Error("CreateAccount: account already exists");
      }

      const payerAccount = ledger.getOrCreateAccount(payerKey);
      if (payerAccount.lamports < lamports) {
        throw new Error("CreateAccount: insufficient funds");
      }

      payerAccount.lamports -= Number(lamports);

      ledger.setAccount(newAccountKey, {
        lamports: Number(lamports),
        owner: ownerPubkey,
        data: Buffer.alloc(Number(space)),
        executable: false,
      });
      break;
    }

    case 2: {
      // Transfer
      if (data.length < 4 + 8) throw new Error("Transfer: invalid data length");
      if (accounts.length < 2)
        throw new Error("Transfer: need at least 2 accounts");

      const lamports = readU64LE(data, 4);
      const fromKey = accounts[0].toBase58();
      const toKey = accounts[1].toBase58();

      if (!signers.has(fromKey))
        throw new Error("Transfer: source must be a signer");

      const fromAccount = ledger.getOrCreateAccount(fromKey);
      if (fromAccount.lamports < lamports) {
        throw new Error("Transfer: insufficient lamports");
      }

      const toAccount = ledger.getOrCreateAccount(toKey);
      fromAccount.lamports -= Number(lamports);
      toAccount.lamports += Number(lamports);
      break;
    }

    case 1: {
      // Assign
      if (accounts.length < 1)
        throw new Error("Assign: need at least 1 account");
      if (data.length < 4 + 32) throw new Error("Assign: invalid data length");
      const accountKey = accounts[0].toBase58();
      if (!signers.has(accountKey))
        throw new Error("Assign: account must be a signer");
      const ownerPubkey = new PublicKey(data.slice(4, 36)).toBase58();
      const account = ledger.getOrCreateAccount(accountKey);
      account.owner = ownerPubkey;
      break;
    }

    case 8: {
      // Allocate
      if (accounts.length < 1)
        throw new Error("Allocate: need at least 1 account");
      if (data.length < 4 + 8) throw new Error("Allocate: invalid data length");
      const accountKey = accounts[0].toBase58();
      if (!signers.has(accountKey))
        throw new Error("Allocate: account must be a signer");
      const space = readU64LE(data, 4);
      const account = ledger.getOrCreateAccount(accountKey);
      if (account.data.length > 0)
        throw new Error("Allocate: account already has data");
      account.data = Buffer.alloc(Number(space));
      break;
    }

    default:
      throw new Error(`System program: unknown instruction ${discriminator}`);
  }
}

function executeTokenProgram(ix, accounts, signers) {
  const data = ix.data;
  if (data.length < 1) throw new Error("Token program: empty instruction data");

  const discriminator = data[0];

  switch (discriminator) {
    case 20: {
      // InitializeMint2
      if (data.length < 1 + 1 + 32 + 1 + 32)
        throw new Error("InitializeMint2: invalid data");
      if (accounts.length < 1)
        throw new Error("InitializeMint2: need mint account");

      const decimals = data[1];
      const mintAuthority = new PublicKey(data.slice(2, 34)).toBase58();
      const hasFreezeAuth = data[34];
      const freezeAuthority = hasFreezeAuth
        ? new PublicKey(data.slice(35, 67)).toBase58()
        : null;

      const mintKey = accounts[0].toBase58();
      const mintAccount = ledger.getAccount(mintKey);
      if (!mintAccount)
        throw new Error("InitializeMint2: mint account does not exist");

      // Check if already initialized
      if (mintAccount.data.length >= 82) {
        const isInitialized = mintAccount.data[81 - 37]; // Check isInitialized flag
        // Actually let's check the proper offset
        // Layout: [4 mintAuthOpt][32 mintAuth][8 supply][1 decimals][1 isInit][4 freezeAuthOpt][32 freezeAuth]
        // = 4+32+8+1+1+4+32 = 82
        if (mintAccount.data.length >= 82 && mintAccount.data[45] === 1) {
          throw new Error("InitializeMint2: already initialized");
        }
      }

      const mintData = Buffer.alloc(82);
      // mintAuthorityOption (u32 LE) = 1 (Some)
      mintData.writeUInt32LE(1, 0);
      // mintAuthority (32 bytes)
      Buffer.from(new PublicKey(mintAuthority).toBytes()).copy(mintData, 4);
      // supply (u64 LE) = 0
      writeU64LE(mintData, 36, 0n);
      // decimals (u8)
      mintData[44] = decimals;
      // isInitialized (u8)
      mintData[45] = 1;
      // freezeAuthorityOption
      if (hasFreezeAuth && freezeAuthority) {
        mintData.writeUInt32LE(1, 46);
        Buffer.from(new PublicKey(freezeAuthority).toBytes()).copy(
          mintData,
          50,
        );
      } else {
        mintData.writeUInt32LE(0, 46);
      }

      mintAccount.data = mintData;
      break;
    }

    case 18: {
      // InitializeAccount3
      if (data.length < 1 + 32)
        throw new Error("InitializeAccount3: invalid data");
      if (accounts.length < 2)
        throw new Error("InitializeAccount3: need token account and mint");

      const owner = new PublicKey(data.slice(1, 33)).toBase58();
      const tokenAccountKey = accounts[0].toBase58();
      const mintKey = accounts[1].toBase58();

      const tokenAccount = ledger.getAccount(tokenAccountKey);
      if (!tokenAccount)
        throw new Error("InitializeAccount3: token account does not exist");

      const tokenData = Buffer.alloc(165);
      // mint (32 bytes)
      Buffer.from(new PublicKey(mintKey).toBytes()).copy(tokenData, 0);
      // owner (32 bytes)
      Buffer.from(new PublicKey(owner).toBytes()).copy(tokenData, 32);
      // amount (u64 LE) = 0
      writeU64LE(tokenData, 64, 0n);
      // delegate option (4 bytes option + 32 bytes) = None
      tokenData.writeUInt32LE(0, 72);
      // state (u8) = 1 (initialized)
      tokenData[108] = 1;
      // isNative option (4 bytes + 8 bytes) = None
      tokenData.writeUInt32LE(0, 109);
      // delegatedAmount (u64 LE) = 0
      writeU64LE(tokenData, 121, 0n);
      // closeAuthority option (4 bytes + 32 bytes) = None
      tokenData.writeUInt32LE(0, 129);

      tokenAccount.data = tokenData;
      tokenAccount.owner = TOKEN_PROGRAM_ID;
      break;
    }

    case 7: {
      // MintTo
      if (data.length < 1 + 8) throw new Error("MintTo: invalid data");
      if (accounts.length < 3)
        throw new Error("MintTo: need mint, destination, authority");

      const amount = readU64LE(data, 1);
      const mintKey = accounts[0].toBase58();
      const destKey = accounts[1].toBase58();
      const authorityKey = accounts[2].toBase58();

      if (!signers.has(authorityKey))
        throw new Error("MintTo: authority must be a signer");

      const mintAccount = ledger.getAccount(mintKey);
      if (!mintAccount || mintAccount.data.length < 82)
        throw new Error("MintTo: invalid mint");

      // Verify authority matches mintAuthority
      const mintAuthOption = mintAccount.data.readUInt32LE(0);
      if (mintAuthOption !== 1) throw new Error("MintTo: no mint authority");
      const mintAuth = new PublicKey(mintAccount.data.slice(4, 36)).toBase58();
      if (mintAuth !== authorityKey)
        throw new Error("MintTo: authority mismatch");

      const destAccount = ledger.getAccount(destKey);
      if (!destAccount || destAccount.data.length < 165)
        throw new Error("MintTo: invalid destination");

      // Add amount to destination
      const currentAmount = readU64LE(destAccount.data, 64);
      writeU64LE(destAccount.data, 64, BigInt(currentAmount) + BigInt(amount));

      // Add amount to supply
      const currentSupply = readU64LE(mintAccount.data, 36);
      writeU64LE(mintAccount.data, 36, BigInt(currentSupply) + BigInt(amount));
      break;
    }

    case 3: {
      // Transfer
      if (data.length < 1 + 8) throw new Error("Token Transfer: invalid data");
      if (accounts.length < 3)
        throw new Error("Token Transfer: need source, destination, owner");

      const amount = readU64LE(data, 1);
      const sourceKey = accounts[0].toBase58();
      const destKey = accounts[1].toBase58();
      const ownerKey = accounts[2].toBase58();

      if (!signers.has(ownerKey))
        throw new Error("Token Transfer: owner must be a signer");

      const sourceAccount = ledger.getAccount(sourceKey);
      if (!sourceAccount || sourceAccount.data.length < 165)
        throw new Error("Token Transfer: invalid source");

      const sourceOwner = new PublicKey(
        sourceAccount.data.slice(32, 64),
      ).toBase58();
      if (sourceOwner !== ownerKey) {
        // Check if delegate
        const delegateOption = sourceAccount.data.readUInt32LE(72);
        if (delegateOption === 1) {
          const delegate = new PublicKey(
            sourceAccount.data.slice(76, 108),
          ).toBase58();
          if (delegate !== ownerKey)
            throw new Error("Token Transfer: owner mismatch");
        } else {
          throw new Error("Token Transfer: owner mismatch");
        }
      }

      const destAccount = ledger.getAccount(destKey);
      if (!destAccount || destAccount.data.length < 165)
        throw new Error("Token Transfer: invalid destination");

      const sourceAmount = readU64LE(sourceAccount.data, 64);
      if (sourceAmount < amount)
        throw new Error("Token Transfer: insufficient balance");

      writeU64LE(sourceAccount.data, 64, BigInt(sourceAmount) - BigInt(amount));
      const destAmount = readU64LE(destAccount.data, 64);
      writeU64LE(destAccount.data, 64, BigInt(destAmount) + BigInt(amount));
      break;
    }

    case 12: {
      // TransferChecked
      if (data.length < 1 + 8 + 1)
        throw new Error("TransferChecked: invalid data");
      if (accounts.length < 4)
        throw new Error(
          "TransferChecked: need source, mint, destination, owner",
        );

      const amount = readU64LE(data, 1);
      const expectedDecimals = data[9];

      const sourceKey = accounts[0].toBase58();
      const mintKey = accounts[1].toBase58();
      const destKey = accounts[2].toBase58();
      const ownerKey = accounts[3].toBase58();

      if (!signers.has(ownerKey))
        throw new Error("TransferChecked: owner must be a signer");

      // Verify decimals
      const mintAccount = ledger.getAccount(mintKey);
      if (!mintAccount || mintAccount.data.length < 82)
        throw new Error("TransferChecked: invalid mint");
      if (mintAccount.data[44] !== expectedDecimals)
        throw new Error("TransferChecked: decimals mismatch");

      const sourceAccount = ledger.getAccount(sourceKey);
      if (!sourceAccount || sourceAccount.data.length < 165)
        throw new Error("TransferChecked: invalid source");

      const sourceOwner = new PublicKey(
        sourceAccount.data.slice(32, 64),
      ).toBase58();
      if (sourceOwner !== ownerKey) {
        const delegateOption = sourceAccount.data.readUInt32LE(72);
        if (delegateOption === 1) {
          const delegate = new PublicKey(
            sourceAccount.data.slice(76, 108),
          ).toBase58();
          if (delegate !== ownerKey)
            throw new Error("TransferChecked: owner mismatch");
        } else {
          throw new Error("TransferChecked: owner mismatch");
        }
      }

      const destAccount = ledger.getAccount(destKey);
      if (!destAccount || destAccount.data.length < 165)
        throw new Error("TransferChecked: invalid destination");

      const sourceAmount = readU64LE(sourceAccount.data, 64);
      if (sourceAmount < amount)
        throw new Error("TransferChecked: insufficient balance");

      writeU64LE(sourceAccount.data, 64, BigInt(sourceAmount) - BigInt(amount));
      const destAmount = readU64LE(destAccount.data, 64);
      writeU64LE(destAccount.data, 64, BigInt(destAmount) + BigInt(amount));
      break;
    }

    case 8: {
      // Burn
      if (data.length < 1 + 8) throw new Error("Burn: invalid data");
      if (accounts.length < 3)
        throw new Error("Burn: need tokenAccount, mint, owner");

      const amount = readU64LE(data, 1);
      const tokenAccountKey = accounts[0].toBase58();
      const mintKey = accounts[1].toBase58();
      const ownerKey = accounts[2].toBase58();

      if (!signers.has(ownerKey))
        throw new Error("Burn: owner must be a signer");

      const tokenAccount = ledger.getAccount(tokenAccountKey);
      if (!tokenAccount || tokenAccount.data.length < 165)
        throw new Error("Burn: invalid token account");

      const tokenOwner = new PublicKey(
        tokenAccount.data.slice(32, 64),
      ).toBase58();
      if (tokenOwner !== ownerKey) throw new Error("Burn: owner mismatch");

      const currentAmount = readU64LE(tokenAccount.data, 64);
      if (currentAmount < amount) throw new Error("Burn: insufficient balance");

      writeU64LE(tokenAccount.data, 64, BigInt(currentAmount) - BigInt(amount));

      const mintAccount = ledger.getAccount(mintKey);
      if (!mintAccount || mintAccount.data.length < 82)
        throw new Error("Burn: invalid mint");

      const currentSupply = readU64LE(mintAccount.data, 36);
      writeU64LE(mintAccount.data, 36, BigInt(currentSupply) - BigInt(amount));
      break;
    }

    case 9: {
      // CloseAccount
      if (accounts.length < 3)
        throw new Error("CloseAccount: need account, destination, owner");

      const tokenAccountKey = accounts[0].toBase58();
      const destKey = accounts[1].toBase58();
      const ownerKey = accounts[2].toBase58();

      if (!signers.has(ownerKey))
        throw new Error("CloseAccount: owner must be a signer");

      const tokenAccount = ledger.getAccount(tokenAccountKey);
      if (!tokenAccount)
        throw new Error("CloseAccount: account does not exist");

      if (tokenAccount.data.length >= 165) {
        const tokenAmount = readU64LE(tokenAccount.data, 64);
        if (tokenAmount > 0n)
          throw new Error("CloseAccount: account balance is not zero");
      }

      // Transfer remaining lamports to destination
      const destAccount = ledger.getOrCreateAccount(destKey);
      destAccount.lamports += tokenAccount.lamports;

      ledger.deleteAccount(tokenAccountKey);
      break;
    }

    case 1: {
      // InitializeAccount
      if (accounts.length < 4)
        throw new Error(
          "InitializeAccount: need token account, mint, owner, rent",
        );
      const tokenAccountKey = accounts[0].toBase58();
      const mintKey = accounts[1].toBase58();
      const ownerKey = accounts[2].toBase58();

      const tokenAccount = ledger.getAccount(tokenAccountKey);
      if (!tokenAccount)
        throw new Error("InitializeAccount: token account does not exist");

      const tokenData = Buffer.alloc(165);
      Buffer.from(new PublicKey(mintKey).toBytes()).copy(tokenData, 0);
      Buffer.from(new PublicKey(ownerKey).toBytes()).copy(tokenData, 32);
      writeU64LE(tokenData, 64, 0n);
      tokenData.writeUInt32LE(0, 72);
      tokenData[108] = 1;
      tokenData.writeUInt32LE(0, 109);
      writeU64LE(tokenData, 121, 0n);
      tokenData.writeUInt32LE(0, 129);

      tokenAccount.data = tokenData;
      tokenAccount.owner = TOKEN_PROGRAM_ID;
      break;
    }

    default:
      throw new Error(`Token program: unknown instruction ${discriminator}`);
  }
}

function executeATAProgram(ix, accounts, signers) {
  if (accounts.length < 6) throw new Error("ATA: need at least 6 accounts");

  const payerKey = accounts[0].toBase58();
  const ataKey = accounts[1].toBase58();
  const ownerKey = accounts[2].toBase58();
  const mintKey = accounts[3].toBase58();

  if (!signers.has(payerKey)) throw new Error("ATA: payer must be a signer");

  // Derive the expected ATA address
  const [expectedAta] = PublicKey.findProgramAddressSync(
    [
      new PublicKey(ownerKey).toBytes(),
      new PublicKey(TOKEN_PROGRAM_ID).toBytes(),
      new PublicKey(mintKey).toBytes(),
    ],
    new PublicKey(ATA_PROGRAM_ID),
  );

  if (expectedAta.toBase58() !== ataKey) {
    throw new Error("ATA: derived address mismatch");
  }

  const existingAccount = ledger.getAccount(ataKey);
  if (
    existingAccount &&
    (existingAccount.lamports > 0 || existingAccount.data.length > 0)
  ) {
    // Check if instruction data indicates idempotent create (disc 1)
    if (ix.data.length > 0 && ix.data[0] === 1) {
      // Idempotent create - just return if already exists
      return;
    }
    throw new Error("ATA: account already exists");
  }

  const rentExempt = ledger.getRentExemptMinimum(165);
  const payerAccount = ledger.getOrCreateAccount(payerKey);
  if (payerAccount.lamports < rentExempt) {
    throw new Error("ATA: payer has insufficient funds for rent");
  }
  payerAccount.lamports -= rentExempt;

  // Create and initialize the token account
  const tokenData = Buffer.alloc(165);
  Buffer.from(new PublicKey(mintKey).toBytes()).copy(tokenData, 0);
  Buffer.from(new PublicKey(ownerKey).toBytes()).copy(tokenData, 32);
  writeU64LE(tokenData, 64, 0n);
  tokenData.writeUInt32LE(0, 72);
  tokenData[108] = 1; // initialized
  tokenData.writeUInt32LE(0, 109);
  writeU64LE(tokenData, 121, 0n);
  tokenData.writeUInt32LE(0, 129);

  ledger.setAccount(ataKey, {
    lamports: rentExempt,
    owner: TOKEN_PROGRAM_ID,
    data: tokenData,
    executable: false,
  });
}

// ============================================================================
// Transaction Processing
// ============================================================================

function processTransaction(encodedTx, encoding) {
  // Decode the transaction
  let txBuffer;
  if (encoding === "base64") {
    txBuffer = Buffer.from(encodedTx, "base64");
  } else {
    // Try base64 by default for sendTransaction
    txBuffer = Buffer.from(encodedTx, "base64");
  }

  let tx;
  try {
    tx = Transaction.from(txBuffer);
  } catch (e) {
    throw new Error("Failed to deserialize transaction: " + e.message);
  }

  // Check blockhash
  const recentBlockhash = tx.recentBlockhash;
  if (!ledger.blockhashes.has(recentBlockhash)) {
    throw new Error("Transaction uses unknown blockhash");
  }

  // Verify signatures
  const message = tx.serializeMessage();
  const signers = new Set();

  for (let i = 0; i < tx.signatures.length; i++) {
    const sigInfo = tx.signatures[i];
    const pubkey = sigInfo.publicKey.toBase58();
    const signature = sigInfo.signature;

    if (!signature || signature.every((b) => b === 0)) {
      throw new Error(`Missing signature for ${pubkey}`);
    }

    const valid = nacl.sign.detached.verify(
      message,
      signature,
      sigInfo.publicKey.toBytes(),
    );

    if (!valid) {
      throw new Error(`Invalid signature for ${pubkey}`);
    }

    signers.add(pubkey);
  }

  // Execute instructions
  for (const ix of tx.instructions) {
    const programId = ix.programId.toBase58();
    const accountKeys = ix.keys.map((k) => k.pubkey);

    // Add signers from instruction keys that are marked as signers
    for (const key of ix.keys) {
      if (key.isSigner && signers.has(key.pubkey.toBase58())) {
        // Already tracked
      }
    }

    switch (programId) {
      case SYSTEM_PROGRAM_ID:
        executeSystemProgram(ix, accountKeys, signers);
        break;
      case TOKEN_PROGRAM_ID:
        executeTokenProgram(ix, accountKeys, signers);
        break;
      case ATA_PROGRAM_ID:
        executeATAProgram(ix, accountKeys, signers);
        break;
      default:
        // Skip unknown programs (like sysvar, etc.)
        break;
    }
  }

  // Record the transaction signature
  const txSig = bs58.encode(tx.signatures[0].signature);
  ledger.recordSignature(txSig, null);
  ledger.incrementSlot();
  ledger.generateNewBlockhash();

  return txSig;
}

// ============================================================================
// RPC Method Handlers
// ============================================================================

const rpcMethods = {
  getVersion(_params) {
    return { "solana-core": "1.16.0", "feature-set": 1 };
  },

  getSlot(_params) {
    return ledger.slot;
  },

  getBlockHeight(_params) {
    return ledger.blockHeight;
  },

  getHealth(_params) {
    return "ok";
  },

  getLatestBlockhash(_params) {
    return {
      context: { slot: ledger.slot },
      value: {
        blockhash: ledger.currentBlockhash,
        lastValidBlockHeight: ledger.lastValidBlockHeight,
      },
    };
  },

  getBalance(params) {
    if (!params || params.length < 1) {
      throw { code: -32602, message: "Invalid params: missing pubkey" };
    }
    const pubkey = params[0];
    try {
      new PublicKey(pubkey);
    } catch {
      throw { code: -32602, message: "Invalid params: invalid pubkey" };
    }
    const account = ledger.getAccount(pubkey);
    return {
      context: { slot: ledger.slot },
      value: account ? account.lamports : 0,
    };
  },

  getAccountInfo(params) {
    if (!params || params.length < 1) {
      throw { code: -32602, message: "Invalid params: missing pubkey" };
    }
    const pubkey = params[0];
    try {
      new PublicKey(pubkey);
    } catch {
      throw { code: -32602, message: "Invalid params: invalid pubkey" };
    }

    const account = ledger.getAccount(pubkey);
    if (!account) {
      return {
        context: { slot: ledger.slot },
        value: null,
      };
    }

    return {
      context: { slot: ledger.slot },
      value: {
        data: [account.data.toString("base64"), "base64"],
        executable: account.executable,
        lamports: account.lamports,
        owner: account.owner,
        rentEpoch: 0,
      },
    };
  },

  getMinimumBalanceForRentExemption(params) {
    if (!params || params.length < 1) {
      throw { code: -32602, message: "Invalid params: missing data size" };
    }
    const dataSize = params[0];
    return ledger.getRentExemptMinimum(dataSize);
  },

  getTokenAccountBalance(params) {
    if (!params || params.length < 1) {
      throw { code: -32602, message: "Invalid params: missing pubkey" };
    }
    const pubkey = params[0];
    const account = ledger.getAccount(pubkey);
    if (
      !account ||
      account.data.length < 165 ||
      account.owner !== TOKEN_PROGRAM_ID
    ) {
      throw { code: -32602, message: "Invalid token account" };
    }

    // Read the mint from the token account data to get decimals
    const mintPubkey = new PublicKey(account.data.slice(0, 32)).toBase58();
    const mintAccount = ledger.getAccount(mintPubkey);
    let decimals = 0;
    if (mintAccount && mintAccount.data.length >= 82) {
      decimals = mintAccount.data[44];
    }

    const amount = readU64LE(account.data, 64);

    return {
      context: { slot: ledger.slot },
      value: {
        amount: amount.toString(),
        decimals: decimals,
        uiAmount: Number(amount) / Math.pow(10, decimals),
      },
    };
  },

  getTokenAccountsByOwner(params) {
    if (!params || params.length < 2) {
      throw { code: -32602, message: "Invalid params" };
    }

    const ownerPubkey = params[0];
    const filter = params[1];

    const results = [];

    for (const [pubkey, account] of ledger.accounts) {
      if (account.owner !== TOKEN_PROGRAM_ID) continue;
      if (account.data.length < 165) continue;

      const tokenOwner = new PublicKey(account.data.slice(32, 64)).toBase58();
      if (tokenOwner !== ownerPubkey) continue;

      if (filter.mint) {
        const tokenMint = new PublicKey(account.data.slice(0, 32)).toBase58();
        if (tokenMint !== filter.mint) continue;
      } else if (filter.programId) {
        if (account.owner !== filter.programId) continue;
      }

      results.push({
        pubkey,
        account: {
          data: [account.data.toString("base64"), "base64"],
          executable: account.executable,
          lamports: account.lamports,
          owner: account.owner,
          rentEpoch: 0,
        },
      });
    }

    return {
      context: { slot: ledger.slot },
      value: results,
    };
  },

  requestAirdrop(params) {
    if (!params || params.length < 2) {
      throw { code: -32602, message: "Invalid params" };
    }

    const pubkey = params[0];
    const lamports = params[1];

    try {
      new PublicKey(pubkey);
    } catch {
      throw { code: -32602, message: "Invalid params: invalid pubkey" };
    }

    const account = ledger.getOrCreateAccount(pubkey);
    account.lamports += lamports;

    // Generate a fake signature
    const sig = bs58.encode(crypto.randomBytes(64));
    ledger.recordSignature(sig, null);
    ledger.incrementSlot();
    ledger.generateNewBlockhash();

    return sig;
  },

  sendTransaction(params) {
    if (!params || params.length < 1) {
      throw { code: -32602, message: "Invalid params" };
    }

    const encodedTx = params[0];
    const options = params[1] || {};
    const encoding = options.encoding || "base64";

    try {
      return processTransaction(encodedTx, encoding);
    } catch (e) {
      throw { code: -32003, message: e.message };
    }
  },

  getSignatureStatuses(params) {
    if (!params || params.length < 1 || !Array.isArray(params[0])) {
      throw { code: -32602, message: "Invalid params" };
    }

    const signatures = params[0];
    const value = signatures.map((sig) => {
      const info = ledger.signatures.get(sig);
      if (!info) return null;
      return {
        slot: info.slot,
        confirmations: null,
        err: info.err,
        confirmationStatus: "confirmed",
      };
    });

    return {
      context: { slot: ledger.slot },
      value,
    };
  },

  // Additional methods that @solana/web3.js may call
  getEpochInfo(_params) {
    return {
      absoluteSlot: ledger.slot,
      blockHeight: ledger.blockHeight,
      epoch: 0,
      slotIndex: ledger.slot,
      slotsInEpoch: 432000,
      transactionCount: ledger.signatures.size,
    };
  },

  getRecentBlockhash(_params) {
    // Deprecated but some clients use it
    return {
      context: { slot: ledger.slot },
      value: {
        blockhash: ledger.currentBlockhash,
        feeCalculator: { lamportsPerSignature: 5000 },
      },
    };
  },

  getFees(_params) {
    return {
      context: { slot: ledger.slot },
      value: {
        blockhash: ledger.currentBlockhash,
        feeCalculator: { lamportsPerSignature: 5000 },
        lastValidBlockHeight: ledger.lastValidBlockHeight,
        lastValidSlot: ledger.slot + 150,
      },
    };
  },

  isBlockhashValid(params) {
    if (!params || params.length < 1) {
      throw { code: -32602, message: "Invalid params" };
    }
    const blockhash = params[0];
    return {
      context: { slot: ledger.slot },
      value: ledger.blockhashes.has(blockhash),
    };
  },

  getGenesisHash(_params) {
    return bs58.encode(crypto.randomBytes(32));
  },

  getFeeForMessage(_params) {
    return {
      context: { slot: ledger.slot },
      value: 5000,
    };
  },

  simulateTransaction(params) {
    // Simple simulation - just return success
    return {
      context: { slot: ledger.slot },
      value: {
        err: null,
        logs: [],
        accounts: null,
        unitsConsumed: 0,
      },
    };
  },
};

// ============================================================================
// Utility Functions
// ============================================================================

function readU64LE(buffer, offset) {
  const lo = buffer.readUInt32LE(offset);
  const hi = buffer.readUInt32LE(offset + 4);
  return BigInt(lo) + (BigInt(hi) << 32n);
}

function writeU64LE(buffer, offset, value) {
  const bigVal = BigInt(value);
  buffer.writeUInt32LE(Number(bigVal & 0xffffffffn), offset);
  buffer.writeUInt32LE(Number((bigVal >> 32n) & 0xffffffffn), offset + 4);
}

// ============================================================================
// Express Server
// ============================================================================

const app = express();
app.use(express.json());

app.post("/", (req, res) => {
  const { jsonrpc, id, method, params } = req.body;

  if (jsonrpc !== "2.0" || id === undefined || !method) {
    return res.json({
      jsonrpc: "2.0",
      id: id || null,
      error: { code: -32600, message: "Invalid request" },
    });
  }

  const handler = rpcMethods[method];
  if (!handler) {
    return res.json({
      jsonrpc: "2.0",
      id,
      error: { code: -32601, message: "Method not found" },
    });
  }

  try {
    const result = handler(params || []);
    return res.json({ jsonrpc: "2.0", id, result });
  } catch (e) {
    const code = e.code || -32003;
    const message = e.message || "Internal error";
    return res.json({
      jsonrpc: "2.0",
      id,
      error: { code, message },
    });
  }
});

const PORT = 3000;
app.listen(PORT, () => {
  console.log(`Mini Solana Validator listening on port ${PORT}`);
});
