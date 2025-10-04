import { groth16 } from 'snarkjs';
import poseidonPkg from 'poseidon-lite';
const { poseidon2, poseidon5 } = poseidonPkg;

/**
 * Browser-compatible Zero-Knowledge Proof System for Peace Message
 * Uses fetch API to load ZK circuit files instead of Node.js fs module
 */
export class BrowserZKSystem {
    private chainId: number;
    private contractAddress: string;
    private scheme: number;
    private circuitWasm: ArrayBuffer | null = null;
    private circuitZkey: ArrayBuffer | null = null;
    private verificationKey: any = null;
    private isInitialized = false;

    constructor(options: { chainId?: number; contractAddress?: string } = {}) {
        this.chainId = options.chainId || 8453; // Base mainnet
        this.contractAddress = options.contractAddress || '0x1234567890123456789012345678901234567890';
        this.scheme = 1;
    }

    /**
     * Initialize the system by loading ZK circuit files from public directory
     */
    async ensureInitialized(): Promise<void> {
        if (this.isInitialized) return;

        try {
            // Load circuit files using fetch API (browser-compatible)
            const [wasmResponse, zkeyResponse, vkeyResponse] = await Promise.all([
                fetch('/zk/peace.wasm'),
                fetch('/zk/peace_fixed_final.zkey'),
                fetch('/zk/verification_key_fixed.json')
            ]);

            if (!wasmResponse.ok || !zkeyResponse.ok || !vkeyResponse.ok) {
                throw new Error('Failed to load ZK circuit files');
            }

            this.circuitWasm = await wasmResponse.arrayBuffer();
            this.circuitZkey = await zkeyResponse.arrayBuffer();
            this.verificationKey = await vkeyResponse.json();

            this.isInitialized = true;
            console.log('✅ Browser ZK System initialized successfully');
        } catch (error) {
            console.error('❌ Failed to initialize Browser ZK System:', error);
            throw error;
        }
    }

    /**
     * Real Poseidon5 hash function
     */
    async realPoseidon5(inputs: bigint[]): Promise<bigint> {
        if (inputs.length !== 5) {
            throw new Error('Poseidon5 requires exactly 5 inputs');
        }
        return poseidon5(inputs);
    }

    /**
     * Real Poseidon2 hash function  
     */
    async realPoseidon2(inputs: bigint[]): Promise<bigint> {
        if (inputs.length !== 2) {
            throw new Error('Poseidon2 requires exactly 2 inputs');
        }
        return poseidon2(inputs);
    }

    /**
     * Normalize text (NFC normalization, trim, CRLF->LF)
     */
    private normalizeText(text: string): string {
        return text.normalize('NFC').trim().replace(/\r\n/g, '\n').replace(/\r/g, '\n');
    }

    /**
     * Convert bytes to field element
     */
    private toField(bytes: Uint8Array): bigint {
        let result = 0n;
        for (let i = 0; i < bytes.length; i++) {
            result = (result * 256n + BigInt(bytes[i])) % this.getFieldModulus();
        }
        return result;
    }

    /**
     * Get BN254 field modulus
     */
    private getFieldModulus(): bigint {
        return 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
    }

    /**
     * Convert uint256 to bytes
     */
    private uint256ToBytes(value: bigint): Uint8Array {
        const bytes = new Uint8Array(32);
        let val = value;
        for (let i = 31; i >= 0; i--) {
            bytes[i] = Number(val & 0xFFn);
            val = val >> 8n;
        }
        return bytes;
    }

    /**
     * Convert uint64 to bytes
     */
    private uint64ToBytes(value: number): Uint8Array {
        const bytes = new Uint8Array(8);
        let val = BigInt(value);
        for (let i = 7; i >= 0; i--) {
            bytes[i] = Number(val & 0xFFn);
            val = val >> 8n;
        }
        return bytes;
    }

    /**
     * Convert address to bytes
     */
    private addressToBytes(address: string): Uint8Array {
        const hex = address.replace('0x', '');
        const bytes = new Uint8Array(20);
        for (let i = 0; i < 20; i++) {
            bytes[i] = parseInt(hex.substr(i * 2, 2), 16);
        }
        return bytes;
    }

    /**
     * Calculate field elements for message components
     */
    calculateFieldElements(text: string, timestamp: number) {
        // Normalize text and convert to field element
        const normalizedText = this.normalizeText(text);
        const textHashF = this.toField(new TextEncoder().encode(normalizedText));
        
        // Chain ID field element
        const chainIdBytes = this.uint256ToBytes(BigInt(this.chainId));
        const chainIdF = this.toField(chainIdBytes);
        
        // Contract address field element
        const contractBytes = this.addressToBytes(this.contractAddress);
        const contractF = this.toField(contractBytes);
        
        // Timestamp bucket (minute granularity) field element
        const tsBucket = Math.floor(timestamp / 60);
        const tsBucketBytes = this.uint64ToBytes(tsBucket);
        const tsBucketF = this.toField(tsBucketBytes);
        
        return {
            textHashF,
            chainIdF,
            contractF,
            tsBucketF,
            normalizedText,
            timestamp,
            tsBucket
        };
    }

    /**
     * Create real commitment using Poseidon hash
     */
    async createRealCommitment(text: string, secret: string, timestamp: number): Promise<bigint> {
        await this.ensureInitialized();

        // Validate inputs
        if (!text || text.trim().length === 0) {
            throw new Error('Message text cannot be empty');
        }
        if (!secret || secret.trim().length === 0) {
            throw new Error('Secret passphrase cannot be empty');
        }
        if (secret.includes('\n') || secret.includes('\r') || secret.includes('\t')) {
            throw new Error('Secret passphrase cannot contain line breaks or tabs');
        }

        // Calculate field elements
        const fieldElements = this.calculateFieldElements(text, timestamp);
        
        // Secret field element
        const sF = this.toField(new TextEncoder().encode(secret));
        
        // d = Poseidon5([textHashF, chainIdF, contractF, 0, tsBucketF])
        const d = await this.realPoseidon5([
            fieldElements.textHashF,
            fieldElements.chainIdF,
            fieldElements.contractF,
            0n, // kioskIdF placeholder (set to 0)
            fieldElements.tsBucketF
        ]);
        
        // h = Poseidon2([d, sF])
        const h = await this.realPoseidon2([d, sF]);
        
        return h;
    }

    /**
     * Generate real ZK proof using Groth16
     */
    async generateRealProof(text: string, secret: string, timestamp: number) {
        await this.ensureInitialized();

        // Calculate commitment
        const commitment = await this.createRealCommitment(text, secret, timestamp);
        
        // Calculate field elements
        const fieldElements = this.calculateFieldElements(text, timestamp);
        const sF = this.toField(new TextEncoder().encode(secret));
        
        // Prepare circuit inputs
        const circuitInputs = {
            textHashF: fieldElements.textHashF.toString(),
            chainIdF: fieldElements.chainIdF.toString(),
            contractF: fieldElements.contractF.toString(),
            tsBucketF: fieldElements.tsBucketF.toString(),
            h: commitment.toString(),
            sF: sF.toString()
        };

        try {
            // Generate proof using snarkjs
            const { proof, publicSignals } = await groth16.fullProve(
                circuitInputs,
                this.circuitWasm!,
                this.circuitZkey!
            );

            // Generate message ID
            const messageId = await this.realPoseidon2([
                fieldElements.textHashF,
                fieldElements.tsBucketF
            ]);

            return {
                proof,
                publicSignals,
                commitment,
                messageId: '0x' + messageId.toString(16),
                metadata: {
                    timestamp,
                    chainId: this.chainId,
                    contractAddress: this.contractAddress
                }
            };
        } catch (error) {
            console.error('❌ Failed to generate ZK proof:', error);
            throw new Error('ZK proof generation failed');
        }
    }

    /**
     * Verify real ZK proof
     */
    async verifyRealProof(proofData: any, expectedText: string, expectedTimestamp: number): Promise<boolean> {
        await this.ensureInitialized();

        try {
            // Calculate expected public signals
            const fieldElements = this.calculateFieldElements(expectedText, expectedTimestamp);
            const expectedCommitment = await this.createRealCommitment(expectedText, 'dummy', expectedTimestamp);
            
            const expectedPublicSignals = [
                fieldElements.textHashF.toString(),
                fieldElements.chainIdF.toString(),
                fieldElements.contractF.toString(),
                fieldElements.tsBucketF.toString(),
                proofData.commitment.toString()
            ];

            // Verify proof using snarkjs
            const isValid = await groth16.verify(
                this.verificationKey,
                expectedPublicSignals,
                proofData.proof
            );

            return isValid;
        } catch (error) {
            console.error('❌ Failed to verify ZK proof:', error);
            return false;
        }
    }
}

// Export singleton instance
export const browserZKSystem = new BrowserZKSystem();