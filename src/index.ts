import {
	BSM,
	Hash,
	type PrivateKey,
	PublicKey,
	Script,
	Signature,
	SignedMessage,
	Transaction,
	type TransactionOutput,
	BigNumber,
	Utils,
	OP,
} from "@bsv/sdk";

const { magicHash } = BSM;
const { toHex, toArray, toUTF8, toBase64 } = Utils;

/** SIGMA protocol identifier */
export const SIGMA_PREFIX = "SIGMA";
export const sigmaHex = "5349474d41";

/** Convert hex string to byte array */
const hexToBytes = (hex: string): number[] => {
	const bytes: number[] = [];
	for (let i = 0; i < hex.length; i += 2) {
		bytes.push(Number.parseInt(hex.substring(i, i + 2), 16));
	}
	return bytes;
};

/** Write a 32-bit unsigned integer in little-endian format */
const writeUint32LE = (value: number): number[] => {
	return [
		value & 0xff,
		(value >> 8) & 0xff,
		(value >> 16) & 0xff,
		(value >> 24) & 0xff,
	];
};

export type AuthToken = {
	type: "header" | "query";
	value: string;
	key: string;
};

export type RemoteSigningResponse = {
	address: string;
	sig: string;
	message: string;
	ts: number;
	recovery: number;
};

export enum Algorithm {
	BSM = "BSM",
	BRC77 = "BRC77",
}

export type Sig = {
	address: string;
	signature: string;
	algorithm: Algorithm;
	vin: number;
	targetVout: number;
};

export interface SignResponse extends Sig {
	sigmaScript: Script;
	signedTx: Transaction;
}

/** A single opcode or push read directly from raw script bytes */
type ScriptToken = {
	/** opcode byte */
	op: number;
	/** offset of the opcode byte in the script */
	start: number;
	/** offset just past the end of this token (opcode + any push data) */
	end: number;
	/** push data, if this token is a push */
	data?: number[];
};

/** Location of a SIGMA instance within raw script bytes */
type SigmaLocation = {
	/** offset of the separator (OP_RETURN or the `|` push) preceding SIGMA */
	separatorStart: number;
	/** offset just past the final SIGMA field (vin) */
	end: number;
	/** index of the "SIGMA" push in the token list */
	sigmaTokenIndex: number;
	/** offset of the "SIGMA" push */
	sigmaStart: number;
	algorithm: number[];
	address: number[];
	signature: number[];
	vin: number[];
};

const SIGMA_BYTES = toArray(SIGMA_PREFIX, "utf8");
const PIPE = 0x7c;

/**
 * Walk raw script bytes opcode by opcode, respecting push boundaries.
 *
 * Unlike Script.fromBinary, this does not fold everything after OP_RETURN
 * into a single chunk, so protocol data appended after an OP_RETURN (MAP,
 * `|`, SIGMA, ...) stays addressable with exact byte offsets. A push that
 * runs past the end of the script terminates the walk.
 */
function tokenize(bytes: number[]): ScriptToken[] {
	const tokens: ScriptToken[] = [];
	let pos = 0;
	while (pos < bytes.length) {
		const start = pos;
		const op = bytes[pos++];
		let len = -1;
		if (op === OP.OP_0) {
			len = 0;
		} else if (op >= 0x01 && op <= 0x4b) {
			len = op;
		} else if (op === OP.OP_PUSHDATA1) {
			if (pos + 1 > bytes.length) break;
			len = bytes[pos];
			pos += 1;
		} else if (op === OP.OP_PUSHDATA2) {
			if (pos + 2 > bytes.length) break;
			len = bytes[pos] | (bytes[pos + 1] << 8);
			pos += 2;
		} else if (op === OP.OP_PUSHDATA4) {
			if (pos + 4 > bytes.length) break;
			len =
				(bytes[pos] |
					(bytes[pos + 1] << 8) |
					(bytes[pos + 2] << 16) |
					(bytes[pos + 3] << 24)) >>>
				0;
			pos += 4;
		}
		if (len === -1) {
			tokens.push({ op, start, end: pos });
			continue;
		}
		if (pos + len > bytes.length) break;
		tokens.push({ op, start, end: pos + len, data: bytes.slice(pos, pos + len) });
		pos += len;
	}
	return tokens;
}

const bytesEqual = (a: number[], b: number[]): boolean =>
	a.length === b.length && a.every((v, i) => v === b[i]);

/**
 * OP_RETURN opcode, or exactly the two bytes 0x01 0x7c (a direct one-byte
 * push of `|`). Non-canonical pushes of `|` (OP_PUSHDATA1/2/4) are not
 * separators.
 */
const isSeparator = (t: ScriptToken): boolean =>
	t.op === OP.OP_RETURN || (t.op === 0x01 && t.data?.[0] === PIPE);

/**
 * Locate every SIGMA instance in raw script bytes.
 * An instance is a separator (OP_RETURN or `|`) followed by a push of
 * "SIGMA" and four more data pushes, none of them a separator: algorithm,
 * address, signature, vin. Matches @1sat/templates and go-sigma.
 */
function locateSigmaInstances(bytes: number[]): SigmaLocation[] {
	const tokens = tokenize(bytes);
	const found: SigmaLocation[] = [];
	for (let i = 0; i + 5 < tokens.length; i++) {
		if (!isSeparator(tokens[i])) continue;
		const sigmaToken = tokens[i + 1];
		if (!sigmaToken.data || !bytesEqual(sigmaToken.data, SIGMA_BYTES)) continue;
		const fields = tokens.slice(i + 2, i + 6);
		// Each field must be a data push and must not itself be a separator.
		// A malformed section is skipped; scanning resumes at the token after
		// its separator, so a later valid section is still found.
		if (fields.some((f) => f.data === undefined || isSeparator(f))) continue;
		const [algorithm, address, signature, vin] = fields.map((f) => f.data as number[]);
		found.push({
			separatorStart: tokens[i].start,
			end: tokens[i + 5].end,
			sigmaTokenIndex: i + 1,
			sigmaStart: sigmaToken.start,
			algorithm,
			address,
			signature,
			vin,
		});
		i += 5; // skip past this instance's fields
	}
	return found;
}

/**
 * Build a Script from raw bytes with one chunk per opcode/push (no folding
 * after OP_RETURN), so the signed output keeps addressable chunks.
 */
function scriptFromBytes(bytes: number[]): Script {
	const tokens = tokenize(bytes);
	const script = new Script(
		tokens.map((t) => (t.data === undefined ? { op: t.op } : { op: t.op, data: t.data })),
	);
	if (!bytesEqual(script.toBinary(), bytes)) {
		throw new Error("SIGMA: signed script does not re-serialize to its own bytes");
	}
	return script;
}

/**
 * Parse SIGMA instances from a script by walking its raw bytes
 */
function parseSigmaInstances(script: Script, targetVout: number): Sig[] {
	return locateSigmaInstances(script.toBinary()).map((loc) => ({
		algorithm: toUTF8(loc.algorithm) as Algorithm,
		address: toUTF8(loc.address),
		signature: toBase64(loc.signature),
		vin: Number.parseInt(toUTF8(loc.vin), 10),
		targetVout,
	}));
}

/**
 * Count SIGMA instances in a script
 */
function countSigmaInstances(script: Script): number {
	return locateSigmaInstances(script.toBinary()).length;
}

/**
 * Find the position of a SIGMA instance in the script.
 * Returns the index of the "SIGMA" push among the script's opcodes
 * (walked from raw bytes), or -1 if not found
 */
function findSigmaPosition(script: Script, instanceIndex: number): number {
	const loc = locateSigmaInstances(script.toBinary())[instanceIndex];
	return loc ? loc.sigmaTokenIndex : -1;
}

export class Sigma {
	private _inputHash: number[] | null = null;
	private _dataHash: number[] | null = null;
	private _transaction: Transaction;
	private _sigmaInstance: number;
	private _refVin: number;
	private _targetVout: number;
	private _sig: Sig | null;

	constructor(
		transaction: Transaction,
		targetVout = 0,
		sigmaInstance = 0,
		refVin = 0,
	) {
		this._transaction = transaction;
		this._targetVout = targetVout;
		this._refVin = refVin;
		this._sigmaInstance = sigmaInstance;
		this._sig = this.sig;
		this.setHashes();
	}

	setHashes = () => {
		this._inputHash = this.getInputHash();
		this._dataHash = this.getDataHash();
	};

	setTargetVout = (targetVout: number) => {
		this._targetVout = targetVout;
	};

	setSigmaInstance = (sigmaInstance: number) => {
		this._sigmaInstance = sigmaInstance;
		this.setHashes();
	};

	getMessageHash(): number[] {
		if (!this._inputHash || !this._dataHash) {
			throw new Error("Input hash and data hash must be set");
		}

		const inputBytes = this._inputHash;
		const dataBytes = this._dataHash;
		const combinedHashes = new Uint8Array(inputBytes.length + dataBytes.length);
		combinedHashes.set(inputBytes, 0);
		combinedHashes.set(dataBytes, inputBytes.length);
		return Hash.sha256(Array.from(combinedHashes));
	}

	get transaction(): Transaction {
		return this._transaction;
	}

	/**
	 * The selected instance must exist (re-sign) or be the next one (append)
	 */
	private _assertSignableInstance(count: number = this.getSigInstanceCount()) {
		if (this._sigmaInstance > count) {
			throw new Error(
				`SIGMA: cannot sign instance ${this._sigmaInstance}: the output has ${count} instance(s); sign an existing instance or instance ${count} to append`,
			);
		}
	}

	/**
	 * Apply signature to transaction and update state
	 * Common logic for both BSM and BRC-77 signing
	 */
	private _applySignature(signedAsm: string, sig: Sig): SignResponse {
		const sigmaScript = Script.fromASM(signedAsm);
		this._sig = sig;

		// Work on raw bytes: chunks/ASM of a script parsed from hex fold
		// everything after OP_RETURN into one chunk.
		const existingBytes = this.targetTxOut?.lockingScript.toBinary() ?? [];
		const existingTokens = tokenize(existingBytes);
		const tokenizedEnd = existingTokens[existingTokens.length - 1]?.end ?? 0;
		if (tokenizedEnd !== existingBytes.length) {
			// A push that runs past the end of the script would swallow the
			// appended separator, leaving a SIGMA no verifier can find.
			throw new Error(
				"SIGMA: cannot sign: the target output script ends in a truncated push",
			);
		}

		const instances = locateSigmaInstances(existingBytes);
		this._assertSignableInstance(instances.length);
		const sigmaBytes = sigmaScript.toBinary();
		let newBytes: number[];
		if (this._sigmaInstance < instances.length) {
			// Re-sign an existing instance (e.g. replace a dummy signature):
			// swap its SIGMA fields in place. Bytes before its separator, which
			// are what its data hash covers, are unchanged.
			const loc = instances[this._sigmaInstance];
			newBytes = [
				...existingBytes.slice(0, loc.sigmaStart),
				...sigmaBytes,
				...existingBytes.slice(loc.end),
			];
		} else {
			// Append a new instance after a separator
			const containsOpReturn = existingTokens.some((t) => t.op === OP.OP_RETURN);
			const separator = containsOpReturn ? [0x01, PIPE] : [OP.OP_RETURN];
			newBytes = [...existingBytes, ...separator, ...sigmaBytes];
		}
		const newScript = scriptFromBytes(newBytes);

		const signedTx = new Transaction(
			this._transaction.version,
			this._transaction.inputs.map((i) => ({ ...i })),
			this._transaction.outputs.map((o) => ({ ...o })),
		);
		signedTx.outputs[this._targetVout] = {
			satoshis: this.targetTxOut?.satoshis,
			lockingScript: newScript,
		} as TransactionOutput;

		this._transaction = signedTx;

		return { sigmaScript, signedTx, ...this._sig };
	}

	/**
	 * Sign with BSM (internal)
	 */
	_sign(signature: Signature, address: string, recovery: number): SignResponse {
		if (recovery === undefined) {
			throw new Error("Failed recovery missing");
		}

		const vin = this._refVin === -1 ? this._targetVout : this._refVin;
		const signedAsm = `${sigmaHex} ${toHex(toArray(Algorithm.BSM))} ${toHex(toArray(address))} ${signature.toCompact(recovery, true, "hex")} ${toHex(toArray(vin.toString()))}`;

		const sig: Sig = {
			algorithm: Algorithm.BSM,
			address,
			signature: signature.toCompact(recovery, true, "base64") as string,
			vin,
			targetVout: this._targetVout,
		};

		return this._applySignature(signedAsm, sig);
	}

	/**
	 * Sign with Sigma protocol
	 *
	 * The instance selected by `sigmaInstance` decides what happens:
	 * - equal to the current instance count: a new instance is appended after
	 *   a separator (OP_RETURN, or `|` if the script already has an OP_RETURN)
	 * - less than the count: that existing instance is re-signed in place
	 *   (e.g. replacing a dummy signature used for fee estimation). Only its
	 *   SIGMA fields change; it still covers the bytes before its own separator
	 * - greater than the count: throws
	 *
	 * Each instance signs every byte before its own separator, including all
	 * earlier instances. Re-signing an earlier instance therefore invalidates
	 * every later instance on the same output; re-sign those afterwards, in order.
	 *
	 * @param privateKey - a @bsv/sdk PrivateKey
	 * @param algorithm - signing algorithm (default: BSM)
	 * @param verifier - for BRC77, optional public key of specific verifier (omit for anyone-can-verify)
	 */
	sign(privateKey: PrivateKey, algorithm: Algorithm = Algorithm.BSM, verifier?: PublicKey): SignResponse {
		this._assertSignableInstance();
		const message = this.getMessageHash();

		if (algorithm === Algorithm.BRC77) {
			return this._signBRC77(message, privateKey, verifier);
		}

		const signature = BSM.sign(message, privateKey, "raw") as Signature;
		const address = privateKey.toAddress();
		const h = new BigNumber(magicHash(message));
		const recovery = signature.CalculateRecoveryFactor(privateKey.toPublicKey(), h);

		return this._sign(signature, address, recovery);
	}

	/**
	 * Sign with BRC-77 message signing protocol
	 */
	private _signBRC77(message: number[], privateKey: PrivateKey, verifier?: PublicKey): SignResponse {
		const vin = this._refVin === -1 ? this._targetVout : this._refVin;
		const address = privateKey.toAddress();
		const brc77Sig = SignedMessage.sign(message, privateKey, verifier);

		const signedAsm = `${sigmaHex} ${toHex(toArray(Algorithm.BRC77))} ${toHex(toArray(address))} ${toHex(brc77Sig)} ${toHex(toArray(vin.toString()))}`;

		const sig: Sig = {
			algorithm: Algorithm.BRC77,
			address,
			signature: toBase64(brc77Sig),
			vin,
			targetVout: this._targetVout,
		};

		return this._applySignature(signedAsm, sig);
	}

	async remoteSign(
		keyHost: string,
		authToken?: AuthToken,
	): Promise<SignResponse> {
		this._assertSignableInstance();
		const headers = authToken
			? {
					[authToken.key]: authToken.value,
				}
			: {};

		const url = `${keyHost}/sign${
			authToken?.type === "query"
				? `?${authToken?.key}=${authToken?.value}`
				: ""
		}`;

		const requestBody = {
			message: toHex(this.getMessageHash()),
			encoding: "hex",
		};

		try {
			const response = await fetch(url, {
				method: "POST",
				headers: {
					...headers,
					"Content-Type": "application/json",
					Accept: "application/json",
				},
				body: JSON.stringify(requestBody),
			});

			if (!response.ok) {
				const errorResponse = await response.text();
				console.error("Response Error:", errorResponse);
				throw new Error(`HTTP Error: ${response.status}`);
			}

			const responseData = (await response.json()) as RemoteSigningResponse;
			const { address, sig, recovery } = responseData;
			const signature = Signature.fromCompact(sig, "base64");

			return this._sign(signature, address, recovery);
		} catch (error) {
			console.error("Fetch Error:", error);
			throw error;
		}
	}

	/**
	 * Verify the signature
	 * @param recipientPrivateKey - for BRC77 private signatures, the recipient's private key
	 */
	verify = (recipientPrivateKey?: PrivateKey) => {
		if (!this.sig) {
			throw new Error("No signature data provided");
		}
		const msgHash = this.getMessageHash();
		if (!msgHash) {
			throw new Error("No tx data provided");
		}

		if (this.sig.algorithm === Algorithm.BRC77) {
			// BRC-77 verification
			const sigBytes = toArray(this.sig.signature, "base64");
			if (!SignedMessage.verify(msgHash, sigBytes, recipientPrivateKey)) {
				return false;
			}

			// BRC-77 serializes the signer's 33-byte identity public key
			// immediately after its 4-byte version field.
			const signerPublicKey = PublicKey.fromDER(sigBytes.slice(4, 37));
			return signerPublicKey.toAddress() === this.sig.address;
		}

		// BSM verification
		const signature = Signature.fromCompact(this.sig.signature, "base64");
		const recovery = deduceRecovery(signature, msgHash, this.sig.address);
		return recovery !== -1;
	};

	getInputHash = (): number[] => {
		// if vin is -1, we're signing the corresponding input
		// so we use this._targetVout as the vin
		// this allows for better compatibility with partially signed transactions
		// where the anchor input index is not known
		const vin = this._refVin === -1 ? this._targetVout : this._refVin;
		return this._getInputHashByVin(vin);
	};

	private _getInputHashByVin = (vin: number): number[] => {
		const txIn = this._transaction.inputs[vin];
		if (txIn?.sourceTXID) {
			// Build outpoint: 32-byte txid + 4-byte output index (little endian)
			const txidBytes = hexToBytes(txIn.sourceTXID);
			const indexBytes = writeUint32LE(txIn.sourceOutputIndex);
			const outpointBytes = [...txidBytes, ...indexBytes];
			return Hash.sha256(outpointBytes);
		}
		// using dummy hash
		return Hash.sha256(new Array(32).fill(0));
	};

	/**
	 * Gets the Hash.sha256 for a given sigma instance within an output script
	 * An example of 2 instances would be a user signature followed by a platform signature
	 */
	getDataHash = (): number[] => {
		if (!this._transaction) {
			throw new Error("No transaction provided");
		}
		const outputScript =
			this._transaction?.outputs[this._targetVout].lockingScript;

		// Hash the raw script bytes before the separator (OP_RETURN or `|`)
		// that precedes the selected SIGMA instance. Raw bytes are used because
		// parsed chunks fold everything after OP_RETURN into one chunk.
		const bytes = outputScript.toBinary();
		const loc = locateSigmaInstances(bytes)[this._sigmaInstance];
		if (loc) {
			return Hash.sha256(bytes.slice(0, loc.separatorStart));
		}

		// If no SIGMA found, return the hash for the entire script
		return Hash.sha256(bytes);
	};

	get targetTxOut(): TransactionOutput | null {
		return this._transaction.outputs[this._targetVout] || null;
	}

	/**
	 * Get the signature from the selected sigma instance
	 * Parses raw script bytes, so it works the same before and after a hex round trip
	 */
	get sig(): Sig | null {
		const output = this._transaction.outputs[this._targetVout];
		if (!output?.lockingScript) {
			return this._sig;
		}

		const instances = parseSigmaInstances(output.lockingScript, this._targetVout);

		if (instances.length === 0) {
			return this._sig;
		}

		return instances[this._sigmaInstance] ?? null;
	}

	getSigInstanceCount(): number {
		const script = this.targetTxOut?.lockingScript;
		if (!script) return 0;
		return countSigmaInstances(script);
	}

	getSigInstancePosition(): number {
		const script = this.targetTxOut?.lockingScript;
		if (!script) return -1;
		return findSigmaPosition(script, this._sigmaInstance);
	}
}

/**
 * Deduce the recovery factor for a given signature
 * @returns Recovery factor (0-3) or -1 if recovery is not possible
 */
const deduceRecovery = (
	signature: Signature,
	message: number[],
	address: string,
): number => {
	for (let recovery = 0; recovery < 4; recovery++) {
		try {
			const publicKey = signature.RecoverPublicKey(
				recovery,
				new BigNumber(magicHash(message)),
			);
			const sigFitsPubkey = BSM.verify(message, signature, publicKey);
			if (sigFitsPubkey && publicKey.toAddress() === address) {
				return recovery;
			}
		} catch {
			// try next recovery
		}
	}
	return -1;
};
