use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use sha2::{Digest, Sha256};
use crate::p2p::P2PClient;
use ed25519_dalek::Keypair; 
use ed25519_dalek::Signer;

// --- CONSTANTS ---
// In a real system, this would be a list of 3-5 Federated DIDs.
pub const OPERATOR_DID: &str = "did:key:z6MkkL42J483fQf7s1R3b1C5w5X3g8h7v9Y6Z2e1D2c1A4B3E";

// --- TYPE ALIASES ---
pub type HashType = String;
pub type Signature = Vec<u8>;
pub type Did = String;

// --- TRANSACTION COMPONENTS ---

/// Represents an unspent transaction output (UTXO).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, Hash)]
pub struct TxOutput {
    pub amount: u64,
    pub recipient_did: Did,
}

/// Represents a transaction input, referencing a prior UTXO.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct TxInput {
    pub previous_tx_cid: HashType,
    pub previous_output_index: u32,
    pub signature: Signature, // The signature provided by the spender
}

// --- NEW: Transaction Payload Definition ---
#[derive(Serialize, Deserialize, Debug, Clone)]
pub enum TransactionData {
    // 1. STANDARD TRANSACTION (User-to-User Payment)
    Transfer {
        inputs: Vec<TxInput>,
        outputs: Vec<TxOutput>,
    },
    // 2. TOKEN ISSUANCE (Operator-Only Action)
    // Used to create new tokens (iUSD) against fiat collateral.
    Mint {
        recipient_did: Did, // The user receiving the newly minted tokens
        amount: u64,        // The amount of tokens to create (1:1 with fiat)
    },
    // 3. TOKEN REDEMPTION (Destroying Tokens)
    // Used when a user redeems their iUSD for fiat currency.
    Burn {
        owner_did: Did,       // The user redeeming the tokens
        inputs: Vec<TxInput>, // REQUIRED: Proof of ownership (UTXOs being spent/burned)
        amount: u64,          // The amount being destroyed
    },
}

/// The structure used for hashing and signing the transaction payload.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct SignableTransaction {
    pub timestamp: u64,
    pub nonce: u64,
    pub fee: u64,
    pub data: TransactionData,
}

/// The final, broadcastable transaction.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Transaction {
    pub timestamp: u64,
    pub nonce: u64,
    pub fee: u64,
    pub data: TransactionData,
    pub signature: Signature, // Signature of the entire signable payload
}

// --- BLOCK COMPONENTS (REMOVED PoW) ---

/// Defines the header for the Proof-of-Authority (PoA) block.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct BlockHeader {
    pub index: u64,
    pub timestamp: u64,
    pub previous_hash: HashType,
    pub transactions_root: HashType, 
    // --- PoA Fields ---
    pub proposer_did: Did,           // MUST be a Fortis Operator DID
    pub proposer_signature: Signature, // The Operator's cryptographic proof
}

/// Defines the transactions contained in the block.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct BlockBody {
    pub transactions: Vec<Transaction>,
}

// --- BLOCKCHAIN CORE ---

#[derive(Serialize, Deserialize, Debug)]
pub struct Blockchain {
    pub chain: Vec<BlockHeader>,
    
    // UTXO Set: Key is "TxCID:OutputIndex", Value is the TxOutput
    #[serde(skip)]
    pub utxo_set: HashMap<String, TxOutput>, 
    
    // Pool of unconfirmed transactions (TxCID -> Transaction)
    pub transactions_pool: HashMap<HashType, Transaction>,
    
    // Block bodies stored separately (BlockHeader Hash -> BlockBody)
    pub block_bodies: HashMap<HashType, BlockBody>, 

    #[serde(skip)]
    pub p2p_client: P2PClient,
}


// --- CORE IMPLEMENTATIONS ---

impl Blockchain {
    pub fn new(p2p_client: P2PClient) -> Self { 
        Blockchain {
            chain: Vec::new(),
            utxo_set: HashMap::new(),
            transactions_pool: HashMap::new(),
            block_bodies: HashMap::new(),
            p2p_client,
        }
    }
    
    /// Recalculates the entire UTXO set by scanning the confirmed chain.
    pub fn rebuild_utxo_set(&mut self) -> Result<(), String> {
        let mut temp_utxo_set: HashMap<String, TxOutput> = HashMap::new();
        let mut spent_utxos: HashSet<String> = HashSet::new();

        for header in &self.chain {
            if let Some(body) = self.block_bodies.get(&create_block_hash(header)) {
                for (transaction_index, tx) in body.transactions.iter().enumerate() {
                    let tx_cid = hex::encode(create_transaction_cid(tx));
                    
                    match &tx.data {
                        TransactionData::Transfer { inputs, outputs } => {
                            // 1. Process inputs (mark as spent)
                            for input in inputs {
                                let spent_key = format!("{}:{}", input.previous_tx_cid, input.previous_output_index);
                                spent_utxos.insert(spent_key);
                            }
                            // 2. Process outputs (add to temp UTXO set)
                            for (i, output) in outputs.iter().enumerate() {
                                let utxo_key = format!("{}:{}", tx_cid, i);
                                temp_utxo_set.insert(utxo_key, output.clone());
                            }
                        },
                        TransactionData::Mint { recipient_did: _, amount } => {
                            // 1. MINT: NO inputs consumed. Create a single new UTXO.
                            let recipient_did = match &tx.data {
                                TransactionData::Mint { recipient_did, .. } => recipient_did.clone(),
                                _ => continue, // Should not happen
                            };

                            let output = TxOutput {
                                recipient_did, 
                                amount: *amount,
                            };
                            let utxo_key = format!("{}:{}", tx_cid, 0); // Mint transactions have only one implicit output (index 0)
                            temp_utxo_set.insert(utxo_key, output.clone());
                        },
                        TransactionData::Burn { owner_did: _, inputs, amount: _ } => {
                            // 1. BURN: Consume all inputs (proof of ownership). NO outputs created.
                            for input in inputs {
                                let spent_key = format!("{}:{}", input.previous_tx_cid, input.previous_output_index);
                                spent_utxos.insert(spent_key);
                            }
                            // NO outputs created, value is destroyed.
                        }
                    }
                }
            }
        }
        
        // Final UTXO set contains all generated UTXOs that haven't been spent
        self.utxo_set = temp_utxo_set.into_iter()
            .filter(|(key, _)| !spent_utxos.contains(key))
            .collect();

        Ok(())
    }

    pub fn get_utxos_for_did(&self, did: &Did) -> HashMap<String, TxOutput> {
        self.utxo_set.iter()
            .filter(|(_, output)| output.recipient_did == *did)
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }

    pub fn get_balance_of_did(&self, did: &Did) -> u64 {
        self.get_utxos_for_did(did).values().map(|output| output.amount).sum()
    }

    pub fn get_block_body(&self, header: &BlockHeader) -> Option<BlockBody> {
        let hash = create_block_hash(header);
        self.block_bodies.get(&hash).cloned()
    }

    /// Checks the pending transaction pool for UTXO double-spending.
    pub fn is_utxo_spent_in_pool(&self, prev_tx_cid: &HashType, index: u32) -> bool {
        for tx in self.transactions_pool.values() {
            // Only Transfer and Burn use inputs
            let inputs = match &tx.data {
                TransactionData::Transfer { inputs, .. } => inputs,
                TransactionData::Burn { inputs, .. } => inputs,
                _ => continue, // Mint transactions have no inputs
            };
            
            for input in inputs {
                if input.previous_tx_cid == *prev_tx_cid && input.previous_output_index == index {
                    return true;
                }
            }
        }
        false
    }
    
    /// Finds the highest confirmed nonce used by a DID.
    pub fn get_last_nonce_for_did(&self, did: &Did) -> u64 {
        let mut max_nonce = 0;
        
        for header in &self.chain {
            if let Some(body) = self.get_block_body(header) {
                for tx in body.transactions.iter() {
                    // Simplified: check if the DID is the one who signed the transaction
                    let signer_did = match tx.get_signer_did_from_tx(self) {
                        Ok(d) => d,
                        Err(_) => continue, // Skip unidentifiable transactions
                    };

                    if signer_did == *did {
                        max_nonce = max_nonce.max(tx.nonce);
                    }
                }
            }
        }
        max_nonce
    }

    /// Helper to determine the DID who signed the transaction.
    pub fn get_signer_did_from_tx(&self, tx: &Transaction) -> Result<Did, String> {
        match &tx.data {
            TransactionData::Mint { .. } => Ok(OPERATOR_DID.to_string()),
            TransactionData::Transfer { inputs, .. } | TransactionData::Burn { inputs, .. } => {
                // For Transfer and Burn, the signer is the owner of the first input's UTXO
                if let Some(first_input) = inputs.first() {
                    let utxo_key = format!("{}:{}", first_input.previous_tx_cid, first_input.previous_output_index);
                    // Check UTXO set for the owner
                    if let Some(output) = self.utxo_set.get(&utxo_key) {
                        return Ok(output.recipient_did.clone());
                    }
                }
                Err("Cannot determine sender DID or transaction has no inputs.".to_string())
            }
        }
    }

    pub fn add_transaction(&mut self, tx: Transaction, verify: impl Fn(&str, &Transaction) -> bool) -> Result<(), String> {
        let signer_did = self.get_signer_did_from_tx(&tx)?;

        // 1. Nonce Check
        let last_confirmed_nonce = self.get_last_nonce_for_did(&signer_did);
        if tx.nonce <= last_confirmed_nonce {
            return Err(format!("Transaction rejected: Nonce {} is not higher than last confirmed nonce {} for DID {}.", tx.nonce, last_confirmed_nonce, signer_did));
        }

        // 2. Signature and Fee/Input Validation
        if !verify(signer_did.as_str(), &tx) {
             return Err("Transaction rejected: Invalid signature.".to_string());
        }

        match &tx.data {
            TransactionData::Mint { amount, .. } => {
                // MINT RULES:
                if signer_did != OPERATOR_DID {
                    return Err("Mint transaction rejected: Only the Fortis Operator can mint tokens.".to_string());
                }
                if *amount == 0 {
                    return Err("Mint transaction rejected: Amount must be greater than zero.".to_string());
                }
                if tx.fee != 0 {
                    return Err("Mint transaction rejected: Fees are not charged on Mint transactions.".to_string());
                }
            },
            TransactionData::Transfer { inputs, outputs } | TransactionData::Burn { inputs, .. } => {
                // TRANSFER/BURN RULES (UTXO checks):
                let mut input_sum: u64 = 0;

                for input in inputs {
                    let utxo_key = format!("{}:{}", input.previous_tx_cid, input.previous_output_index);
                    if let Some(output) = self.utxo_set.get(&utxo_key) {
                        // CRITICAL: Input UTXO must belong to the signer DID
                        if output.recipient_did != signer_did {
                             return Err("Transaction rejected: Input UTXO does not belong to the signer.".to_string());
                        }
                        input_sum += output.amount;
                    } else {
                        return Err(format!("Transaction rejected: UTXO {} already spent or does not exist.", utxo_key));
                    }
                }

                if inputs.is_empty() {
                    return Err("Transfer/Burn transaction rejected: Must have inputs.".to_string());
                }
                
                let output_sum: u64 = match &tx.data {
                    TransactionData::Transfer { outputs, .. } => outputs.iter().map(|o| o.amount).sum(),
                    TransactionData::Burn { amount, .. } => *amount, // Value to be burned is the output equivalent
                    _ => 0,
                };
                
                // CRITICAL: Check balance integrity (Inputs must cover value + fee)
                if input_sum < output_sum + tx.fee {
                    return Err(format!("Transaction rejected: Inputs ({}) do not cover outputs ({}) plus fee ({}).", input_sum, output_sum, tx.fee));
                }
            }
        }

        let tx_cid = hex::encode(create_transaction_cid(&tx));
        self.transactions_pool.insert(tx_cid, tx);
        Ok(())
    }
    
    /// Fortis Operator function to propose a new block (REPLACING mine_pending_transactions)
    pub fn propose_new_block(
        &mut self,
        operator_keypair: &Keypair, 
    ) -> Result<HashType, String> {
        if self.transactions_pool.is_empty() {
            return Err("No transactions in the pool to propose.".to_string());
        }

        let mut transactions: Vec<Transaction> = self.transactions_pool.values().cloned().collect();

        // 1. FEE COLLECTION (Automated Mint for Operator Revenue)
        let total_fees_collected: u64 = transactions.iter().map(|tx| tx.fee).sum();
        
        if total_fees_collected > 0 {
            // Create a MINT transaction to pay the collected fees to the Operator DID
            let fee_mint_tx_data = TransactionData::Mint {
                recipient_did: OPERATOR_DID.to_string(),
                amount: total_fees_collected,
            };

            // Prepare signable payload for the fee transaction
            let fee_signable_tx = SignableTransaction {
                timestamp: std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs(),
                nonce: self.get_last_nonce_for_did(OPERATOR_DID) + 1, // Get next nonce for Operator
                fee: 0,
                data: fee_mint_tx_data.clone(),
            };

            let tx_bytes = serde_json::to_vec(&fee_signable_tx).expect("Failed to serialize fee tx");
            let signature = operator_keypair.sign(&tx_bytes);

            let fee_transaction = Transaction {
                timestamp: fee_signable_tx.timestamp,
                nonce: fee_signable_tx.nonce,
                fee: 0, // Mint transactions themselves do not incur a fee
                data: fee_mint_tx_data,
                signature: signature.to_bytes().to_vec(),
            };

            transactions.push(fee_transaction);
            println!("💰 Collected {} TL in fees and included Mint transaction for Operator.", total_fees_collected);
        }

        let new_block_body = BlockBody { transactions };
        let tx_root_hash = hex::encode(create_block_body_hash(&new_block_body));
        
        let previous_hash = if let Some(last_header) = self.chain.last() {
            create_block_hash(last_header)
        } else {
            // Genesis block hash (all zeros)
            "0000000000000000000000000000000000000000000000000000000000000000".to_string()
        };

        // Create the unsigned header
        let mut new_header = BlockHeader {
            index: self.chain.len() as u64,
            timestamp: std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs(),
            previous_hash,
            transactions_root: tx_root_hash.clone(),
            proposer_did: OPERATOR_DID.to_string(), 
            proposer_signature: Vec::new(), // Placeholder for signature
        };

        // Sign the header with the Operator's key (PoA)
        let header_bytes = serde_json::to_vec(&new_header).unwrap();
        let signature = operator_keypair.sign(&header_bytes);
        new_header.proposer_signature = signature.to_bytes().to_vec();

        let block_hash = create_block_hash(&new_header);

        // Commit to state
        self.chain.push(new_header.clone());
        self.block_bodies.insert(block_hash.clone(), new_block_body);
        self.transactions_pool.clear();
        self.rebuild_utxo_set().unwrap();

        Ok(block_hash)
    }

    /// Syncs with peers and resolves chain conflicts (PoA: longest chain rule still applies). (STUB)
    pub fn sync_and_resolve_chain(&mut self, _verify_block: impl Fn(&BlockHeader, &BlockBody) -> Result<(), String>) -> Result<(), String> {
        let peer_chain = self.p2p_client.request_latest_chain();

        if let Some(remote_chain) = peer_chain {
            if remote_chain.chain.len() > self.chain.len() {
                println!("! Found a longer chain from a peer. Switching chains...");
                
                let old_pool = std::mem::take(&mut self.transactions_pool);

                self.chain = remote_chain.chain;
                self.block_bodies = remote_chain.block_bodies;
                self.rebuild_utxo_set().unwrap(); 

                let mut re_added_count = 0;
                // Re-add unconfirmed transactions to the new chain's pool
                for tx in old_pool.values() {
                    let is_confirmed = self.chain.iter()
                        .filter_map(|h| self.get_block_body(h))
                        .any(|b| {
                            b.transactions.iter().any(|confirmed_tx| {
                                hex::encode(create_transaction_cid(confirmed_tx)) == hex::encode(create_transaction_cid(tx))
                            })
                        });

                    if !is_confirmed {
                        if self.add_transaction(tx.clone(), |_, _| true).is_ok() { 
                            re_added_count += 1;
                        }
                    }
                }
                println!("! Chain switch complete. Re-added {} transactions to the pool.", re_added_count);
                return Ok(());
            }
        }
        Ok(())
    }

}

// --- UTILITY FUNCTIONS ---

/// Creates the hash (CID) of a transaction.
pub fn create_transaction_cid(tx: &Transaction) -> [u8; 32] {
    let signable_tx = SignableTransaction {
        timestamp: tx.timestamp,
        nonce: tx.nonce,
        fee: tx.fee,
        data: tx.data.clone(),
    };
    let serialized = serde_json::to_string(&signable_tx).unwrap();
    let mut hasher = Sha256::new();
    hasher.update(serialized);
    hasher.finalize().into()
}

/// Creates the hash of a block header.
pub fn create_block_hash(header: &BlockHeader) -> HashType {
    // Only hash the fields that define the block's deterministic content.
    let hashable_header = BlockHeader {
        index: header.index,
        timestamp: header.timestamp,
        previous_hash: header.previous_hash.clone(),
        transactions_root: header.transactions_root.clone(),
        proposer_did: header.proposer_did.clone(),
        proposer_signature: Vec::new(), // Exclude signature for hash calculation
    };
    
    let serialized = serde_json::to_string(&hashable_header).unwrap();
    let mut hasher = Sha256::new();
    hasher.update(serialized);
    hex::encode(hasher.finalize())
}

/// Creates the hash of the block body (used as the transactions_root).
pub fn create_block_body_hash(body: &BlockBody) -> [u8; 32] {
    let serialized = serde_json::to_string(body).unwrap();
    let mut hasher = Sha256::new();
    hasher.update(serialized);
    hasher.finalize().into()
}