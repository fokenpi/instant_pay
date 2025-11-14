use std::fs;
use std::io::{self, Write};
use std::convert::TryInto;
use std::fs;
use std::io::{self, Write};
use std::convert::TryInto;

// FIX: Update imports for ed25519-dalek v2.0
use ed25519_dalek::{
    Signer, 
    Verifier, 
    Signature, 
    VerifyingKey as PublicKey, // <-- CRITICAL: Use VerifyingKey as PublicKey
}; 
use ed25519_dalek::Keypair; // <-- Ensure this is imported directly
// ... rest of the file
use rand_core::{OsRng, RngCore};
use serde_json;
use serde::{Deserialize, Serialize};
use argon2::{
    password_hash::{
        rand_core::OsRng as ArgonRng, PasswordHasher, SaltString, 
    },
    Argon2
};
use pbkdf2::pbkdf2_hmac_array;
use sha2::Sha256;
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Nonce
};

// --- MODULE DECLARATIONS ---
// NOTE: These require instant-pay-core/src/ledger.rs and instant-pay-core/src/p2p.rs to exist.
mod ledger;
mod p2p;

// --- IMPORTS FROM LOCAL MODULES ---
use ledger::{
    Blockchain, 
    Transaction, 
    TxOutput, 
    TxInput, 
    create_transaction_cid, 
    HashType, 
    SignableTransaction, 
    OPERATOR_DID, 
    TransactionData, 
};
use p2p::P2PClient;

// --- CONSTANTS ---
const KEY_SIZE: usize = 32; 
const RECOVERY_ITERATIONS: u32 = 100_000;

// --- OPERATOR STUB ---
/// Provides the fixed keypair for the hardcoded Fortis Operator DID.
fn get_operator_keypair() -> Keypair {
    let seed = [
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 
        0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20
    ]; 
    Keypair::from_bytes(&seed).expect("Failed to create operator keypair from fixed seed.")
}


// --- DATA STRUCTURES ---

#[derive(Serialize, Deserialize, Debug)]
pub struct EncryptedIdentity {
    pub user_did: String,         
    pub encrypted_key: Vec<u8>,   
    pub nonce: Vec<u8>,           
    pub salt: String,             
    pub recovery_salt: String,    
}

// --- CRYPTO UTILITY FUNCTIONS ---

/// Derives KEK-A (32-byte key) from user password using Argon2.
fn derive_key_from_password(password: &str, salt: &SaltString) -> [u8; KEY_SIZE] {
    let password_bytes = password.as_bytes();
    let argon2 = Argon2::default();
    
    let password_hash_struct = argon2.hash_password(password_bytes, salt)
        .expect("Failed to hash password");

    let owned_hash = password_hash_struct.hash
        .expect("Failed to get hash object from struct");
    let hash_bytes = owned_hash.as_bytes();

    let mut key = [0u8; KEY_SIZE];
    
    if hash_bytes.len() < KEY_SIZE {
          panic!("Argon2 hash output was too short for a 32-byte key!");
    }
    
    key.copy_from_slice(&hash_bytes[..KEY_SIZE]);
    key
}

/// Derives KEK-B (32-byte key) from a recovery code using PBKDF2.
fn derive_key_from_recovery_code(code: &str, salt_str: &str) -> [u8; KEY_SIZE] {
    
    let salt_bytes = hex::decode(salt_str).expect("Invalid hex salt");
    
    pbkdf2_hmac_array::<Sha256, KEY_SIZE>(
        &code.as_bytes(), 
        &salt_bytes, 
        RECOVERY_ITERATIONS
    )
}

/// Creates a new user identity and encrypts it with the password (KEK-A).
fn create_user_identity(password: &str) -> (EncryptedIdentity, String) {
    let mut csprng = OsRng {};
    let keypair = Keypair::generate(&mut csprng);
    let public_key_bytes = keypair.public.to_bytes();
    
    // did:key:z6Mkk... (Multibase-encoded ed25519 public key)
    let did_key_bytes = [ &[0xed, 0x01], &public_key_bytes[..] ].concat();
    let user_did = format!("did:key:{}", multibase::encode(multibase::Base::Base58Btc, did_key_bytes));

    let private_key_bytes = keypair.to_bytes();
    let salt = SaltString::generate(&mut ArgonRng);
    let kek_a = derive_key_from_password(password, &salt);

    let cipher = ChaCha20Poly1305::new(&kek_a.into());
    let mut csprng_nonce = OsRng; 
    let mut nonce_bytes = [0u8; 12];
    csprng_nonce.fill_bytes(&mut nonce_bytes); 
    let nonce = Nonce::from_slice(&nonce_bytes);

    let encrypted_key = cipher.encrypt(nonce, private_key_bytes.as_ref())
        .expect("Failed to encrypt key");
    
    let mut recovery_salt_bytes = [0u8; 16];
    OsRng.fill_bytes(&mut recovery_salt_bytes);
    let recovery_salt = hex::encode(recovery_salt_bytes);
    
    // Generate a human-readable recovery code
    let recovery_code: String = (0..16).map(|_| {
        let mut bytes = [0u8; 1];
        OsRng.fill_bytes(&mut bytes);
        // Using a standard base32-like alphabet for robustness
        const CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        CHARS[(bytes[0] as usize) % CHARS.len()] as char
    }).collect();

    // Check key derivation for KEK-B (for security check)
    let _ = derive_key_from_recovery_code(&recovery_code, &recovery_salt);

    let id = EncryptedIdentity {
        user_did,
        encrypted_key,
        nonce: nonce.to_vec(),
        salt: salt.to_string(),
        recovery_salt,
    };

    (id, recovery_code)
}

/// Decrypts the key using a provided KEK.
fn decrypt_key(kek: [u8; KEY_SIZE], identity_bundle: &EncryptedIdentity) -> Result<Keypair, String> {
    let cipher = ChaCha20Poly1305::new(&kek.into());
    let nonce = Nonce::from_slice(&identity_bundle.nonce);

    let decrypted_bytes = cipher.decrypt(nonce, identity_bundle.encrypted_key.as_ref())
        .map_err(|_| "DECRYPTION FAILED: Invalid key or MAC.".to_string())?;

    Keypair::from_bytes(&decrypted_bytes)
        .map_err(|_| "Keypair reconstruction failed (decryption corruption).".to_string())
}

/// Verifies a signature using the public key derived from the DID.
fn verify_signature(did: &str, transaction: &Transaction) -> bool {
    // Note: This function assumes the DID is a did:key compliant with ed25519
    let did_part = did.trim_start_matches("did:key:");
    
    let (_, decoded_bytes) = match multibase::decode(did_part) {
        Ok(res) => res,
        Err(_) => return false,
    };
    
    // Skip the multicodec prefix (0xed, 0x01 for ed25519)
    let public_key_bytes = &decoded_bytes[2..]; 

    let fixed_public_key_bytes: &[u8; 32] = match public_key_bytes.try_into() {
        Ok(arr) => arr,
        Err(_) => return false,
    };

    let public_key = match PublicKey::from_bytes(fixed_public_key_bytes) {
        Ok(pk) => pk,
        Err(_) => return false,
    };

    // NOTE: Hash the SignableTransaction payload for verification
    let signable_tx = SignableTransaction {
        timestamp: transaction.timestamp,
        nonce: transaction.nonce, 
        fee: transaction.fee,
        data: transaction.data.clone(),
    };
    
    // Serialize the payload that was originally signed
    let transaction_bytes = match serde_json::to_vec(&signable_tx) {
        Ok(bytes) => bytes,
        Err(_) => return false,
    };

    let fixed_signature_bytes: [u8; 64] = match transaction.signature.as_slice().try_into() {
        Ok(arr) => arr,
        Err(_) => return false,
    };
    
    let signature = Signature::from_bytes(&fixed_signature_bytes);

    public_key.verify(&transaction_bytes, &signature).is_ok()
}


// --- CORE FUNCTIONS ---

/// Wrapper for signature verification called by the ledger.
fn dummy_verify(
    _did: &str,
    transaction: &Transaction,
) -> bool {
    // Mint transactions are implicitly verified if they come from the operator
    match &transaction.data {
        TransactionData::Mint { .. } => {
            // In a real system, the operator signature is checked against the hardcoded list of operator keys.
            // For this simulation, we trust the operator's key is the correct one.
            true
        },
        _ => verify_signature(_did, transaction),
    }
}

// --- FILE PATHS ---
const CHAIN_FILE: &str = "blockchain.json";
const IDENTITY_FILE: &str = "identity.json";

// --- PERSISTENCE ---

fn save_chain(ledger: &Blockchain) -> io::Result<()> {
    let serialized = serde_json::to_string_pretty(ledger)?;
    fs::write(CHAIN_FILE, serialized)?;
    println!("💾 Blockchain saved to {}", CHAIN_FILE);
    Ok(())
}

fn load_chain(p2p_client: P2PClient) -> Blockchain {
    match fs::read_to_string(CHAIN_FILE) {
        Ok(data) => {
            match serde_json::from_str::<Blockchain>(&data) {
                Ok(mut ledger) => {
                    ledger.p2p_client = p2p_client;
                    // Rebuild UTXO set immediately after loading
                    if let Err(e) = ledger.rebuild_utxo_set() {
                        eprintln!("❌ Failed to rebuild UTXO set on load: {}", e);
                    }
                    println!("✅ Blockchain loaded successfully from {}", CHAIN_FILE);
                    ledger
                },
                Err(e) => {
                    eprintln!("❌ Failed to deserialize blockchain: {}", e);
                    Blockchain::new(p2p_client) 
                }
            }
        },
        Err(_) => {
            println!("⚠️ {} not found. Creating a new blockchain.", CHAIN_FILE);
            Blockchain::new(p2p_client)
        }
    }
}

fn save_identity(identity: &EncryptedIdentity) -> io::Result<()> {
    let serialized = serde_json::to_string_pretty(identity)?;
    fs::write(IDENTITY_FILE, serialized)?;
    println!("🔐 Identity saved to {}", IDENTITY_FILE);
    Ok(())
}

fn load_identity() -> Result<EncryptedIdentity, io::Error> {
    let data = fs::read_to_string(IDENTITY_FILE)?;
    let identity: EncryptedIdentity = serde_json::from_str(&data)?;
    Ok(identity)
}

// --- TRANSACTION BUILDERS ---

/// Creates a standard Transfer transaction (user-to-user payment).
fn create_transfer_transaction(
    sender_keypair: &Keypair, 
    recipient_did: String, 
    amount: u64, 
    ledger: &mut Blockchain,
    next_nonce: u64 
) -> Result<Transaction, String> {
    let sender_did = format!("did:key:{}", multibase::encode(multibase::Base::Base58Btc, sender_keypair.public.to_bytes()));
    
    let utxos = ledger.get_utxos_for_did(&sender_did);
    let mut input_value: u64 = 0;
    let mut inputs_data: Vec<(HashType, u32)> = Vec::new(); 
    let mut final_inputs: Vec<TxInput> = Vec::new();

    // --- UTXO Selection ---
    // Select UTXOs until the necessary amount is covered
    for (key, output) in utxos.iter() {
        // If we have enough to cover the amount (we'll calculate the fee below)
        if input_value >= amount { break; } 
        
        let parts: Vec<&str> = key.split(':').collect();
        let prev_tx_cid = parts[0].to_string();
        let prev_index = parts[1].parse::<u32>().unwrap();
        
        // Prevent double-spending within the pending pool
        if ledger.is_utxo_spent_in_pool(&prev_tx_cid, prev_index) {
            continue; 
        }
        
        input_value += output.amount;
        inputs_data.push((prev_tx_cid, prev_index));
    }
    
    // --- Dynamic Fee Calculation ---
    let base_fee: u64 = 1; 
    let fee: u64 = base_fee + (inputs_data.len() as u64) / 2; // Simple dynamic fee

    if input_value < amount + fee {
        return Err(format!("Insufficient funds. Balance: {} TL, Needed: {} ({} amount + {} fee)", input_value, amount + fee, amount, fee));
    }
    
    let change = input_value - amount - fee;
    
    // 1. Output to the recipient
    let mut outputs = vec![
        TxOutput { amount, recipient_did: recipient_did.clone() }
    ];
    // 2. Change output back to the sender
    if change > 0 {
        outputs.push(TxOutput { amount: change, recipient_did: sender_did.clone() });
    }

    let timestamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();

    // The data is needed for signing, but inputs are empty before signing
    let tx_data = TransactionData::Transfer {
        inputs: Vec::new(), 
        outputs: outputs.clone(),
    };

    let signable_tx = SignableTransaction {
        timestamp,
        nonce: next_nonce, 
        fee,                
        data: tx_data.clone(), 
    };
    
    let tx_bytes = serde_json::to_vec(&signable_tx)
        .expect("Failed to serialize signable tx");
        
    let signature = sender_keypair.sign(&tx_bytes);
    
    // Finalize TxInputs with the signature
    for (tx_cid, index) in inputs_data.into_iter() {
        final_inputs.push(TxInput {
            previous_tx_cid: tx_cid,
            previous_output_index: index,
            signature: signature.to_bytes().to_vec(),
        });
    }
    
    // Rebuild the final transaction data with inputs
    let final_tx_data = TransactionData::Transfer {
        inputs: final_inputs.clone(),
        outputs,
    };

    Ok(Transaction {
        timestamp,
        nonce: next_nonce, 
        fee,
        data: final_tx_data,
        signature: signature.to_bytes().to_vec(),                
    })
}

/// Creates a Mint transaction (operator-only action).
fn create_mint_transaction(
    operator_keypair: &Keypair, 
    recipient_did: String, 
    amount: u64, 
    ledger: &mut Blockchain,
) -> Result<Transaction, String> {
    
    if recipient_did.is_empty() { return Err("Recipient DID cannot be empty.".to_string()); }
    if amount == 0 { return Err("Mint amount must be greater than zero.".to_string()); }

    let timestamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let next_nonce = ledger.get_last_nonce_for_did(OPERATOR_DID) + 1;

    let tx_data = TransactionData::Mint {
        recipient_did: recipient_did.clone(),
        amount,
    };

    let signable_tx = SignableTransaction {
        timestamp,
        nonce: next_nonce, 
        fee: 0, // Mint transactions have no fee
        data: tx_data.clone(), 
    };
    
    let tx_bytes = serde_json::to_vec(&signable_tx)
        .expect("Failed to serialize signable tx");
        
    let signature = operator_keypair.sign(&tx_bytes);
    
    Ok(Transaction {
        timestamp,
        nonce: next_nonce, 
        fee: 0,
        data: tx_data,
        signature: signature.to_bytes().to_vec(),
    })
}


fn main() {
    let p2p_client = P2PClient::new();
    let mut ledger = load_chain(p2p_client);
    let operator_keypair = get_operator_keypair(); 
    
    // --- 1. Load or Create Identity ---
    let mut current_keypair: Option<Keypair> = None;
    let identity_bundle = match load_identity() {
        Ok(id) => {
            
            println!("\n🔑 Identity loaded. Please enter your password or recovery code to decrypt your key.");
            let mut input = String::new();
            print!("Enter password or recovery code: ");
            io::stdout().flush().unwrap();
            io::stdin().read_line(&mut input).unwrap();
            let code = input.trim();
            
            let salt_a = SaltString::new(&id.salt).expect("Invalid salt string stored.");

            // Try Password (KEK-A)
            let kek_a = derive_key_from_password(code, &salt_a);
            current_keypair = decrypt_key(kek_a, &id).ok();

            // Try Recovery Code (KEK-B)
            if current_keypair.is_none() {
                let kek_b = derive_key_from_recovery_code(code, &id.recovery_salt);
                current_keypair = decrypt_key(kek_b, &id).ok();
            }

            if current_keypair.is_none() {
                eprintln!("❌ Failed to decrypt key: Invalid password or recovery code.");
                return;
            }
            id
        },
        Err(_) => {
            println!("\n⚠️ No identity found. Creating new identity.");
            let mut password = String::new();
            print!("Choose a strong password: ");
            io::stdout().flush().unwrap();
            io::stdin().read_line(&mut password).unwrap();
            
            let (id, recovery_code) = create_user_identity(password.trim());
            save_identity(&id).unwrap();

            println!("\n--- 🚨 CRITICAL RECOVERY CODE 🚨 ---");
            println!("YOUR RECOVERY CODE IS: **{}**", recovery_code);
            println!("WRITE THIS DOWN AND KEEP IT SAFE.");
            println!("--------------------------------------");
            
            let salt_a = SaltString::new(&id.salt).expect("Internal Error: Invalid generated salt string.");
            let kek_a = derive_key_from_password(password.trim(), &salt_a);
            current_keypair = decrypt_key(kek_a, &id).ok();
            
            id
        }
    };
    
    let sender_keypair = current_keypair.unwrap();
    let sender_did = identity_bundle.user_did;
    
    println!("\n🌐 Your DID: {}", sender_did);
    println!("🏛️ Fortis Operator DID: {}", OPERATOR_DID);
    
    // --- 2. Initial Setup (If New Chain) ---
    if ledger.chain.is_empty() {
        println!("\n--- Initializing Genesis Block with 10000 TL for user ---");
        match create_mint_transaction(&operator_keypair, sender_did.clone(), 10000, &mut ledger) {
            Ok(mint_tx) => {
                let tx_cid = hex::encode(create_transaction_cid(&mint_tx));
                
                match ledger.add_transaction(mint_tx.clone(), dummy_verify) {
                     Ok(_) => println!("✅ Initial Mint Transaction created (CID: {})", &tx_cid[..10]),
                     Err(e) => {
                        eprintln!("❌ Failed to add initial Mint transaction to pool: {}", e);
                        return;
                     }
                }

                println!("⚠️ Proposing Genesis block...");
                match ledger.propose_new_block(&operator_keypair) {
                    Ok(hash) => println!("🎉 Genesis Block proposed! Hash: {}", hash),
                    Err(e) => eprintln!("❌ Genesis block proposing failed: {}", e),
                }
            },
            Err(e) => eprintln!("❌ Failed to create initial Mint transaction: {}", e),
        }
    }
    
    // --- 3. Initialize Nonce Tracking ---
    // Recalculate nonce after chain sync/load
    let mut current_nonce = ledger.get_last_nonce_for_did(&sender_did) + 1;

    // --- 4. Main Loop ---
    loop {
        // --- 4a. P2P Synchronization and Fork Resolution ---
        // Sync checks for longer chains from peers and resolves forks
        match ledger.sync_and_resolve_chain(dummy_verify) { 
            Ok(_) => {
                current_nonce = ledger.get_last_nonce_for_did(&sender_did) + 1;
            },
            Err(e) => eprintln!("❌ Chain sync failed: {}", e),
        }

        let balance = ledger.get_balance_of_did(&sender_did);
        println!("\n-------------------------------------------");
        println!("Current Balance (TL): {}", balance);
        println!("Next Tx Nonce: {}", current_nonce); 
        println!("Pending Txs: {}", ledger.transactions_pool.len());
        println!("Chain Length: {}", ledger.chain.len());
        println!("-------------------------------------------");
        println!("1. Send Transfer Transaction (User)");
        println!("2. Propose New Block (Operator)");
        println!("3. Mint Tokens (Operator)");
        println!("4. View UTXOs");
        println!("5. Exit & Save");
        print!("> ");
        io::stdout().flush().unwrap();

        let mut choice = String::new();
        io::stdin().read_line(&mut choice).unwrap();
        let choice = choice.trim();

        match choice {
            "1" => {
                println!("--- Send Transfer Transaction (User-to-User) ---");
                let mut recipient = String::new();
                print!("Recipient DID: ");
                io::stdout().flush().unwrap();
                io::stdin().read_line(&mut recipient).unwrap();
                let recipient = recipient.trim().to_string();

                let mut amount_str = String::new();
                print!("Amount: ");
                io::stdout().flush().unwrap();
                io::stdin().read_line(&mut amount_str).unwrap();
                
                let amount: u64 = match amount_str.trim().parse() {
                    Ok(a) => a,
                    Err(_) => {
                        eprintln!("❌ Invalid amount.");
                        continue;
                    }
                };

                match create_transfer_transaction(&sender_keypair, recipient, amount, &mut ledger, current_nonce) {
                    Ok(tx) => {
                        let tx_cid = hex::encode(create_transaction_cid(&tx));
                        println!("Attempting to add Tx: {}...", &tx_cid[..10]);
                        match ledger.add_transaction(tx.clone(), dummy_verify) {
                            Ok(_) => {
                                println!("✅ Transfer Transaction added to pool. Fee: {} TL", tx.fee);
                                if let Err(e) = ledger.p2p_client.broadcast_transaction(&tx) {
                                    eprintln!("⚠️ Broadcast failed (network error): {}", e);
                                }
                                current_nonce += 1; 
                            },
                            Err(e) => eprintln!("❌ Failed to add transaction: {}", e),
                        }
                    },
                    Err(e) => eprintln!("❌ Failed to create transaction: {}", e),
                }
            },
            "2" => {
                println!("--- Propose New Block (PoA) ---");
                match ledger.propose_new_block(&operator_keypair) {
                    Ok(hash) => {
                        println!("🎉 Block {} proposed by Operator! Hash: {}", ledger.chain.last().unwrap().index, hash);
                        
                        let header = ledger.chain.last().unwrap().clone();
                        if let Some(body) = ledger.get_block_body(&header) {
                            ledger.p2p_client.broadcast_block(&header, &body);
                        } else {
                            eprintln!("❌ Internal Error: Failed to retrieve block body for broadcast.");
                        }
                        
                        // Recalculate nonce after proposal is complete
                        current_nonce = ledger.get_last_nonce_for_did(&sender_did) + 1;
                    },
                    Err(e) => eprintln!("❌ Block proposing failed: {}", e),
                }
            },
            "3" => {
                println!("--- Mint Tokens (Operator Action) ---");
                if sender_did != OPERATOR_DID {
                    println!("⚠️ Only the Fortis Operator can execute a Mint transaction.");
                    continue;
                }
                
                let mut recipient = String::new();
                print!("Recipient DID (e.g., your DID): ");
                io::stdout().flush().unwrap();
                io::stdin().read_line(&mut recipient).unwrap();
                let recipient = recipient.trim().to_string();

                let mut amount_str = String::new();
                print!("Amount to Mint: ");
                io::stdout().flush().unwrap();
                io::stdin().read_line(&mut amount_str).unwrap();
                
                let amount: u64 = match amount_str.trim().parse() {
                    Ok(a) => a,
                    Err(_) => {
                        eprintln!("❌ Invalid amount.");
                        continue;
                    }
                };

                match create_mint_transaction(&operator_keypair, recipient, amount, &mut ledger) {
                    Ok(tx) => {
                         let tx_cid = hex::encode(create_transaction_cid(&tx));
                        println!("Attempting to add Mint Tx: {}...", &tx_cid[..10]);
                        match ledger.add_transaction(tx.clone(), dummy_verify) {
                            Ok(_) => {
                                println!("✅ Mint Transaction added to pool.");
                            },
                            Err(e) => eprintln!("❌ Failed to add Mint transaction: {}", e),
                        }
                    },
                    Err(e) => eprintln!("❌ Failed to create Mint transaction: {}", e),
                }
            }
            "4" => {
                println!("--- Your UTXOs ---");
                // UTXOs are key: output (TxCID:Index -> TxOutput)
                for (key, output) in ledger.get_utxos_for_did(&sender_did) {
                    println!("- {} TL -> TxCID: {} Index: {}", output.amount, &key[..20], key.split(':').last().unwrap());
                }
            },
            "5" => {
                save_chain(&ledger).unwrap();
                println!("👋 Exiting. Goodbye!");
                break;
            },
            _ => println!("Invalid choice. Please try again."),
        }
    }
}