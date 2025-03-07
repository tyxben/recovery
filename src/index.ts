import * as bip39 from 'bip39';
import { derivePath } from 'ed25519-hd-key';
import { Keypair } from '@solana/web3.js';
import * as ethUtil from 'ethereumjs-wallet';
import HDKey from 'hdkey';
import * as bitcoin from 'bitcoinjs-lib';
import ECPairFactory from 'ecpair';
import * as tinysecp from 'tiny-secp256k1';

// Initialize ECPair with the required elliptic curve implementation
const ECPair = ECPairFactory(tinysecp);

/**
 * Phantom 钱包密钥派生演示
 * 
 * Phantom 钱包使用同一个助记词(recovery phrase)同时生成 secp256k1 和 ed25519 密钥对
 * - secp256k1 用于以太坊兼容链
 * - ed25519 用于 Solana
 */
class PhantomKeyDerivation {
  private mnemonic: string;
  private seed: Buffer;

  constructor(mnemonic?: string) {
    // 如果没有提供助记词，则生成一个新的
    this.mnemonic = mnemonic || bip39.generateMnemonic(256); // 24个单词 (128 是12个单词)
    this.seed = bip39.mnemonicToSeedSync(this.mnemonic);
    
    console.log('助记词:', this.mnemonic);
  }

  /**
   * 派生 Solana 密钥对 (使用 ed25519)
   * Phantom 使用 BIP44 路径: m/44'/501'/0'/0'
   */
  deriveSolanaKeypair(accountIndex: number = 0): Keypair {
    const derivationPath = `m/44'/501'/${accountIndex}'/0'`;
    const { key } = derivePath(derivationPath, this.seed.toString('hex'));
    return Keypair.fromSeed(key);
  }

  /**
   * 派生以太坊密钥对 (使用 secp256k1)
   * Phantom 使用 BIP44 路径: m/44'/60'/0'/0/0
   */
  deriveEthereumKeypair(accountIndex: number = 0): ethUtil.default {
    const hdkey = HDKey.fromMasterSeed(this.seed);
    const derivationPath = `m/44'/60'/${accountIndex}'/0/0`;
    const childKey = hdkey.derive(derivationPath);
    
    if (!childKey.privateKey) {
      throw new Error('无法派生以太坊私钥');
    }
    
    return ethUtil.default.fromPrivateKey(childKey.privateKey);
  }

  /**
   * 派生比特币密钥对 (使用 secp256k1)
   * 比特币使用 BIP44 路径: m/44'/0'/0'/0/0
   */
  deriveBitcoinKeypair(accountIndex: number = 0): { 
    address: string; 
    privateKey: string;
    publicKey: string;
  } {
    const hdkey = HDKey.fromMasterSeed(this.seed);
    const derivationPath = `m/44'/0'/${accountIndex}'/0/0`;
    const childKey = hdkey.derive(derivationPath);
    
    if (!childKey.privateKey || !childKey.publicKey) {
      throw new Error('无法派生比特币私钥');
    }
    
    // 创建比特币密钥对 - 使用独立的 ECPair 库
    const keyPair = ECPair.fromPrivateKey(childKey.privateKey);
    
    // 生成比特币地址 (P2PKH)
    const { address } = bitcoin.payments.p2pkh({ 
      pubkey: Buffer.from(keyPair.publicKey)
    });
    
    return {
      address: address || '',
      privateKey: childKey.privateKey.toString('hex'),
      publicKey: childKey.publicKey.toString('hex')
    };
  }

  /**
   * 展示如何从同一个助记词生成三种不同的密钥对
   */
  demonstrateKeyDerivation(): void {
    // 派生 Solana 密钥对
    const solanaKeypair = this.deriveSolanaKeypair();
    console.log('\n=== Solana 密钥对 (ed25519) ===');
    console.log('公钥:', solanaKeypair.publicKey.toBase58());
    console.log('私钥 (Hex):', Buffer.from(solanaKeypair.secretKey).toString('hex').slice(0, 64));

    // 派生以太坊密钥对
    const ethKeypair = this.deriveEthereumKeypair();
    console.log('\n=== 以太坊密钥对 (secp256k1) ===');
    console.log('地址:', ethKeypair.getAddressString());
    console.log('私钥 (Hex):', ethKeypair.getPrivateKeyString().slice(2));
    
    // 派生比特币密钥对
    const btcKeypair = this.deriveBitcoinKeypair();
    console.log('\n=== 比特币密钥对 (secp256k1) ===');
    console.log('地址:', btcKeypair.address);
    console.log('私钥 (Hex):', btcKeypair.privateKey);
    console.log('公钥 (Hex):', btcKeypair.publicKey);
    
    // 验证这些密钥对来自同一个种子但使用不同的曲线和路径
    console.log('\n=== 密钥派生验证 ===');
    console.log('所有密钥对使用相同的助记词，但不同的派生路径和加密曲线');
    console.log('Solana: ed25519 曲线, 路径: m/44\'/501\'/0\'/0\'');
    console.log('以太坊: secp256k1 曲线, 路径: m/44\'/60\'/0\'/0/0');
    console.log('比特币: secp256k1 曲线, 路径: m/44\'/0\'/0\'/0/0');
  }
}

// 演示
const demo = new PhantomKeyDerivation();
demo.demonstrateKeyDerivation();

// 如果你想使用特定的助记词，可以这样初始化:
// const customDemo = new PhantomKeyDerivation("your twelve word mnemonic phrase here");
// customDemo.demonstrateKeyDerivation();