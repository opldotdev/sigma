import { describe, it, beforeAll, afterAll, mock } from "bun:test";
import * as assert from "node:assert";
import { Sigma, Algorithm } from "./";
import { OP, P2PKH, PrivateKey, Script, Transaction, type TransactionInput, type TransactionOutput, Utils } from "@bsv/sdk";

const { toHex, toArray } = Utils;

const mockAddress = "1ACLHVPVnB8AmLCyD5hPQtPCSCccjiUn7H";
const mockMessage =
  "234900c2e071fe9a8cc2a41a6b40d03bb3dac1475162996500b77149ab66bfd4";
const mockSignature =
  "HxKekpndJQqQDQVAgH/SaInseYRfqtjde0eWZm+fkWc5CRnZ7ey1zJc7dssNb4I+OwcJPfTQLvUHwCxevFRP4HE=";
const mockRecovery = 0;

const originalFetch = globalThis.fetch;

beforeAll(() => {
  globalThis.fetch = mock((url: string, _options: RequestInit) => {
    if (url.includes("http://localhost:21000/sign")) {
      return Promise.resolve({
        ok: true,
        json: () =>
          Promise.resolve({
            address: mockAddress,
            sig: mockSignature,
            message: mockMessage,
            recovery: mockRecovery,
            ts: Date.now(),
          }),
      } as Response);
    }
    return Promise.reject(new Error("Unexpected URL"));
  }) as typeof fetch;
});

afterAll(() => {
  globalThis.fetch = originalFetch;
});

describe("Sigma Protocol", () => {
  // Test data
  const privateKey = PrivateKey.fromWif(
    "KzmFJcMXHufPNHixgHNwXBt3mHpErEUG6WFbmuQdy525DezYAi82"
  );
  const privateKey2 = PrivateKey.fromWif(
    "L1U5FS1PzJwCiFA43hahBUSLytqVoGjSymKSz5WJ92v8YQBBsGZ1"
  );

  const outputScriptAsm = `OP_0 OP_RETURN ${toHex(toArray("pushdata1"))} ${toHex(toArray("pushdata2"))}`;

  const script = Script.fromASM(outputScriptAsm);
  // Build a simple transaction with the output script
  const txOut = { satoshis: 0, lockingScript: script } as TransactionOutput;

  it("signs and verifies a message correctly", () => {
    // Create a new Sigma instance with the transaction and targetVout
    const tx = new Transaction(1, [], [txOut]);
    const sigma = new Sigma(tx, 0, 0);
    // Sign the message
    sigma.sign(privateKey);

    // Verify the signature
    const isValid = sigma.verify();

    assert.strictEqual(isValid, true);
  });

  it("generates a correct output script", () => {
    // Create a new Sigma instance with the transaction and targetVout
    const tx = new Transaction(1, [], [txOut]);
    const sigma = new Sigma(tx, 0, 0);

    const out = sigma.transaction.outputs[0];

    const asm = out?.lockingScript.toASM();

    // Sign the message
    const { signedTx } = sigma.sign(privateKey);

    const asmAfter = signedTx.outputs[0]?.lockingScript.toASM();

    assert.notEqual(asmAfter, asm);
  });

  it("signed tx is verified", () => {
    // Create a new Sigma instance with the transaction and targetVout
    const tx = new Transaction(1, [], [txOut]);
    const sigma = new Sigma(tx, 0, 0);

    // Sign the message
    const { signedTx } = sigma.sign(privateKey);

    const inputHash = toHex(sigma.getInputHash());
    const dataHash = toHex(sigma.getDataHash());
    const messageHash = toHex(sigma.getMessageHash());

    const sigma2 = new Sigma(signedTx);

    //make sure these havent changed
    const inputHash2 = toHex(sigma2.getInputHash());
    const dataHash2 = toHex(sigma2.getDataHash());
    const messageHash2 = toHex(sigma2.getMessageHash());

    assert.strictEqual(inputHash2, inputHash);
    assert.strictEqual(dataHash2, dataHash);
    assert.strictEqual(messageHash2, messageHash);

    assert.strictEqual(sigma2.getSigInstanceCount(), 1);

    const isValid2 = sigma2.verify();
    assert.strictEqual(isValid2, true);
  });

  it("replace a dummy signature with a real one", () => {
    // This is useful for calculating accurate fees considering the size of the
    // signature

    // Sign before adding inputs to create a dummy signature
    const tx = new Transaction(1, [], [txOut]);
    const sigma = new Sigma(tx, 0, 0);

    // Get the hashes before adding inputs
    const inputHash = sigma.getInputHash();
    const dataHash = sigma.getDataHash();

    // add some inputs
    const txIn = {
      sourceTXID:
        "810755d937913d4228e1a4d192046d96c0642e2678d6a90e1cb794b0c2aeb78c",
      sourceOutputIndex: 0,
      sequence: 0xffffffff,
    } as TransactionInput;

    tx.addInput(txIn);

    // input hash should change after adding inputs
    assert.notEqual(sigma.getInputHash(), inputHash);

    // sign again now that inputs have been added
    sigma.sign(privateKey);

    // data hash should change after replacing dummy signature
    assert.notEqual(sigma.getDataHash(), dataHash);

    assert.strictEqual(sigma.verify(), true);
  });

  it("specify an input to sign", () => {
    // This is useful for calculating accurate fees considering the size of the
    // signature

    const tx = new Transaction(1, [], [txOut]);
    // add some inputs
    const txIn = {
      sourceTXID:
        "810755d937913d4228e1a4d192046d96c0642e2678d6a90e1cb794b0c2aeb78b",
      sourceOutputIndex: 0,
      sequence: 0xffffffff,
    } as TransactionInput;

    const txIn2 = {
      sourceTXID:
        "810755d937913d4228e1a4d192046d96c0642e2678d6a90e1cb794b0c2aeb78c",
      sourceOutputIndex: 0,
      sequence: 0xffffffff,
    } as TransactionInput;

    tx.addInput(txIn);
    tx.addInput(txIn2);

    const sigma = new Sigma(tx, 0, 0, 1);
    // sign again now that inputs have been added
    sigma.sign(privateKey);
    assert.strictEqual(sigma.verify(), true);
  });

  it("create a user and platform signature on the same output", () => {
    // This is useful for calculating accurate fees
    // considering the size of the signature
    const tx = new Transaction(1, [], [txOut]);
    const sigma = new Sigma(tx, 0, 0);

    // sign the tx
    const { signedTx } = sigma.sign(privateKey);

    // verify the signature
    assert.strictEqual(sigma.verify(), true);

    // Create another signma instance on the same tx, and same output
    const sigma2 = new Sigma(signedTx, 0, 1);

    // add a second signature with a 2nd key
    sigma2.sign(privateKey2);

    assert.strictEqual(sigma2.verify(), true);

    assert.strictEqual(sigma2.getSigInstanceCount(), 2);

    // check the address for instance 1
    sigma2.setSigmaInstance(0);
    const address = sigma2.sig?.address;
    assert.strictEqual("1ACLHVPVnB8AmLCyD5hPQtPCSCccjiUn7H", address);

    // check the address for instance 2
    sigma2.setSigmaInstance(1);
    const address2 = sigma2.sig?.address;
    assert.strictEqual("1Cz3gyTgV7QgMoU6j51pvHdzeeapXfXDtA", address2);
  });

  it("validate sig from bundled 1sat lib", () => {
    const tx = Transaction.fromHex(
      "0100000001d70d11131d80dcee954926de96d793585c6bc0ed69619a6cc761a20cef1b1bd7010000006a4730440220466ca5d42bd7a8bd2b6ea5770970b03a0c39fa29847f31e0d949dd36bf523b910220379d1c2718ae3300e833201b227ed8159c93f85bcc6eaea4028dafed2559fee24121036232d22ae556320f5a6516e6e75eab89b33760ccf7b3eb5b791a23883da6b1f5ffffffff020100000000000000a776a914c8fcb96f2f16175d37d602c438eb2f64e59e217788ac0063036f7264510a746578742f706c61696e000774657374696e67686a055349474d410342534d22314535533931716e6f4743586d36314d5931617842435a436d4d50414d5a3675457a41206798f75d8b2bc6b6f2b536a9702dac3533528574d6f46acd8e2747ba63a0e70e146adba068c93e2979d010baf9aa47a1daf501381620adc59a09e10508aff46e013015e16005000000001976a9148d3164e5ed6f5ae76d7cb3860b31af4f369e775d88ac00000000"
    );
    const sigma = new Sigma(tx, 0, 0);
    const isValid = sigma.verify();
    assert.strictEqual(isValid, true);
  });

  it("signs a message correctly with remote signing", async () => {
    const outputScriptAsm = `OP_0 OP_RETURN ${toHex(toArray("pushdata1"))} ${toHex(toArray("pushdata2"))}`;

    const script = Script.fromASM(outputScriptAsm);
    const tx = new Transaction();
    const txOut = {
      satoshis: 0,
      lockingScript: script,
    } as TransactionOutput;

    tx.addOutput(txOut);

    const sigma = new Sigma(tx, 0, 0);

    // Call remoteSign method
    const result = await sigma.remoteSign("http://localhost:21000", {
      key: "Authorization",
      value: "Bearer mockToken",
      type: "header",
    });

    // Check the result
    assert.strictEqual(result.address, mockAddress);
    assert.strictEqual(result.signature, mockSignature);
    assert.strictEqual(sigma.verify(), true);
    assert.strictEqual(sigma.sig?.address, mockAddress);
    assert.strictEqual(sigma.sig?.signature, mockSignature);
  });

  it("signs and verifies with BRC-77 algorithm", () => {
    const tx = new Transaction(1, [], [txOut]);
    const sigma = new Sigma(tx, 0, 0);

    // Sign with BRC-77
    sigma.sign(privateKey, Algorithm.BRC77);

    // Verify the signature
    const isValid = sigma.verify();
    assert.strictEqual(isValid, true);
    assert.strictEqual(sigma.sig?.algorithm, Algorithm.BRC77);
  });

  it("BRC-77 signed tx is verified after parsing", () => {
    const tx = new Transaction(1, [], [txOut]);
    const sigma = new Sigma(tx, 0, 0);

    // Sign with BRC-77
    const { signedTx } = sigma.sign(privateKey, Algorithm.BRC77);

    // Create new Sigma instance from signed transaction
    const sigma2 = new Sigma(signedTx);

    assert.strictEqual(sigma2.sig?.algorithm, Algorithm.BRC77);
    assert.strictEqual(sigma2.getSigInstanceCount(), 1);

    const isValid = sigma2.verify();
    assert.strictEqual(isValid, true);
  });

  it("rejects BRC-77 when the envelope signer does not match the claimed address", () => {
    const tx = new Transaction(1, [], [txOut]);
    const sigma = new Sigma(tx, 0, 0);
    const { signedTx } = sigma.sign(privateKey, Algorithm.BRC77);

    const asmChunks = signedTx.outputs[0].lockingScript.toASM().split(" ");
    const sigmaIndex = asmChunks.indexOf(toHex(toArray("SIGMA")));
    assert.notStrictEqual(sigmaIndex, -1);

    const claimedAddress = privateKey2.toAddress();
    asmChunks[sigmaIndex + 2] = toHex(toArray(claimedAddress));
    signedTx.outputs[0].lockingScript = Script.fromASM(asmChunks.join(" "));

    const tamperedSigma = new Sigma(signedTx);
    assert.strictEqual(tamperedSigma.sig?.address, claimedAddress);
    assert.strictEqual(tamperedSigma.verify(), false);
  });

  it("supports mixed BSM and BRC-77 signatures on same output", () => {
    const tx = new Transaction(1, [], [txOut]);
    const sigma = new Sigma(tx, 0, 0);

    // First signature with BSM
    const { signedTx } = sigma.sign(privateKey, Algorithm.BSM);
    assert.strictEqual(sigma.verify(), true);

    // Second signature with BRC-77
    const sigma2 = new Sigma(signedTx, 0, 1);
    sigma2.sign(privateKey2, Algorithm.BRC77);

    assert.strictEqual(sigma2.getSigInstanceCount(), 2);

    // Verify first signature (BSM)
    sigma2.setSigmaInstance(0);
    assert.strictEqual(sigma2.sig?.algorithm, Algorithm.BSM);
    assert.strictEqual(sigma2.verify(), true);

    // Verify second signature (BRC-77)
    sigma2.setSigmaInstance(1);
    assert.strictEqual(sigma2.sig?.algorithm, Algorithm.BRC77);
    assert.strictEqual(sigma2.verify(), true);
  });

  describe("hex round trip (OPL-7486)", () => {
    const pushStr = (str: string): number[] => {
      const d = toArray(str, "utf8");
      return [d.length, ...d];
    };
    const p2pkh = () => new P2PKH().lock(privateKey.toAddress());
    // P2PKH + OP_RETURN MAP SET app test type post, built from raw bytes
    const p2pkhMap = () =>
      Script.fromBinary([
        ...p2pkh().toBinary(),
        OP.OP_RETURN,
        ...pushStr("1PuQa7K62MiKCtssSLKy1kh56WWU7MtUR5"),
        ...pushStr("SET"),
        ...pushStr("app"),
        ...pushStr("test"),
        ...pushStr("type"),
        ...pushStr("post"),
      ]);
    const mkTx = (lockingScript: Script) => {
      const tx = new Transaction();
      tx.addInput({
        sourceTXID: "ab".repeat(32),
        sourceOutputIndex: 1,
        unlockingScript: new Script(),
        sequence: 0xffffffff,
      });
      tx.addOutput({ lockingScript, satoshis: 1 });
      return tx;
    };
    const roundTrip = (tx: Transaction) => Transaction.fromHex(tx.toHex());

    it("verifies a | SIGMA after a MAP OP_RETURN once parsed from hex", () => {
      const { signedTx } = new Sigma(mkTx(p2pkhMap()), 0, 0, 0).sign(privateKey);
      const bytes = signedTx.outputs[0].lockingScript.toBinary();
      // separator is the one-byte push of "|"
      const sigmaAt = toHex(bytes).indexOf(`017c05${toHex(toArray("SIGMA"))}`);
      assert.notStrictEqual(sigmaAt, -1);

      assert.strictEqual(new Sigma(signedTx, 0, 0, 0).verify(), true);
      const parsed = new Sigma(roundTrip(signedTx), 0, 0, 0);
      assert.strictEqual(parsed.getSigInstanceCount(), 1);
      assert.strictEqual(parsed.sig?.address, privateKey.toAddress());
      assert.strictEqual(parsed.verify(), true);
    });

    it("verifies a BRC-77 | SIGMA after a MAP OP_RETURN once parsed from hex", () => {
      const { signedTx } = new Sigma(mkTx(p2pkhMap()), 0, 0, 0).sign(privateKey, Algorithm.BRC77);
      const parsed = new Sigma(roundTrip(signedTx), 0, 0, 0);
      assert.strictEqual(parsed.sig?.algorithm, Algorithm.BRC77);
      assert.strictEqual(parsed.verify(), true);
    });

    it("verifies OP_RETURN SIGMA on a plain P2PKH once parsed from hex", () => {
      const { signedTx } = new Sigma(mkTx(p2pkh()), 0, 0, 0).sign(privateKey);
      const parsed = new Sigma(roundTrip(signedTx), 0, 0, 0);
      assert.strictEqual(parsed.getSigInstanceCount(), 1);
      assert.strictEqual(parsed.verify(), true);
      // data hash covers exactly the P2PKH bytes
      assert.deepStrictEqual(parsed.getDataHash(), new Sigma(mkTx(p2pkh()), 0, 0, 0).getDataHash());
    });

    it("verifies multiple signatures, the second added after a hex round trip", () => {
      const first = new Sigma(mkTx(p2pkhMap()), 0, 0, 0).sign(privateKey).signedTx;
      const second = new Sigma(roundTrip(first), 0, 1, 0).sign(privateKey2).signedTx;
      const parsedTx = roundTrip(second);

      const s0 = new Sigma(parsedTx, 0, 0, 0);
      assert.strictEqual(s0.getSigInstanceCount(), 2);
      assert.strictEqual(s0.sig?.address, privateKey.toAddress());
      assert.strictEqual(s0.verify(), true);

      const s1 = new Sigma(parsedTx, 0, 1, 0);
      assert.strictEqual(s1.sig?.address, privateKey2.toAddress());
      assert.strictEqual(s1.verify(), true);
      // second signature covers the first SIGMA instance
      assert.deepStrictEqual(s1.getDataHash(), new Sigma(roundTrip(first), 0, 1, 0).getDataHash());
    });

    it("does not mistake 0x6a / SIGMA bytes inside a push for a separator", () => {
      // A single push whose payload looks like "OP_RETURN SIGMA BSM a b c"
      const fake = [
        OP.OP_RETURN,
        ...pushStr("SIGMA"),
        ...pushStr("BSM"),
        ...pushStr("addr"),
        ...pushStr("sig"),
        ...pushStr("0"),
      ];
      const script = Script.fromBinary([...p2pkh().toBinary(), OP.OP_RETURN, fake.length, ...fake]);
      const tx = mkTx(script);
      assert.strictEqual(new Sigma(tx, 0, 0, 0).getSigInstanceCount(), 0);

      const { signedTx } = new Sigma(tx, 0, 0, 0).sign(privateKey);
      const parsed = new Sigma(roundTrip(signedTx), 0, 0, 0);
      assert.strictEqual(parsed.getSigInstanceCount(), 1);
      assert.strictEqual(parsed.sig?.address, privateKey.toAddress());
      assert.strictEqual(parsed.verify(), true);
    });

    it("refuses to sign when the target script ends in a truncated push", () => {
      // OP_0 OP_RETURN, then a 2-byte push with no data: appending `01 7c`
      // would be swallowed by that push
      const tx = mkTx(Script.fromBinary([OP.OP_0, OP.OP_RETURN, 0x02]));
      assert.throws(() => new Sigma(tx, 0, 0, 0).sign(privateKey), /truncated push/);
    });

    it("only accepts 01 7c as the | separator, not non-canonical pushes of |", () => {
      const fields = [
        ...pushStr("SIGMA"),
        ...pushStr("BSM"),
        ...pushStr(privateKey.toAddress()),
        65, ...new Array(65).fill(1),
        ...pushStr("0"),
      ];
      for (const pipe of [
        [OP.OP_PUSHDATA1, 0x01, 0x7c],
        [OP.OP_PUSHDATA2, 0x01, 0x00, 0x7c],
        [OP.OP_PUSHDATA4, 0x01, 0x00, 0x00, 0x00, 0x7c],
      ]) {
        const script = Script.fromBinary([...p2pkhMap().toBinary(), ...pipe, ...fields]);
        assert.strictEqual(new Sigma(mkTx(script), 0, 0, 0).getSigInstanceCount(), 0, toHex(pipe));
      }
      // the canonical form is a separator
      const canonical = Script.fromBinary([...p2pkhMap().toBinary(), 0x01, 0x7c, ...fields]);
      assert.strictEqual(new Sigma(mkTx(canonical), 0, 0, 0).getSigInstanceCount(), 1);
    });

    it("ignores a SIGMA push that has no separator before it", () => {
      // Per the spec SIGMA must follow OP_RETURN or `|`. A bare "SIGMA" push in
      // the base script is ordinary data, not an instance.
      const base = Script.fromASM(`OP_0 OP_RETURN 616263 ${toHex(toArray("SIGMA"))} OP_1`);
      const tx = mkTx(base);
      assert.strictEqual(new Sigma(tx, 0, 0, 0).getSigInstanceCount(), 0);

      const { signedTx } = new Sigma(tx, 0, 0, 0).sign(privateKey);
      const parsedTx = roundTrip(signedTx);
      const parsed = new Sigma(parsedTx, 0, 0, 0);
      assert.strictEqual(parsed.getSigInstanceCount(), 1);
      assert.strictEqual(parsed.verify(), true);
      // the signature covers the whole base script, bare SIGMA push included
      assert.deepStrictEqual(parsed.getDataHash(), new Sigma(mkTx(base), 0, 0, 0).getDataHash());
      assert.strictEqual(new Sigma(parsedTx, 0, 1, 0).sig, null);
    });

    describe("multiple instances", () => {
      const privateKey3 = PrivateKey.fromHex("33".repeat(32));
      const dummyKey = PrivateKey.fromHex("44".repeat(32));

      const expectInstances = (tx: Transaction, keys: PrivateKey[]) => {
        for (const [label, t] of [["in memory", tx], ["after hex", roundTrip(tx)]] as const) {
          assert.strictEqual(new Sigma(t, 0, 0, 0).getSigInstanceCount(), keys.length, label);
          keys.forEach((key, i) => {
            const s = new Sigma(t, 0, i, 0);
            assert.strictEqual(s.sig?.address, key.toAddress(), `${label} #${i}`);
            assert.strictEqual(s.verify(), true, `${label} #${i}`);
          });
        }
      };

      it("signs and verifies 2 and 3 instances with different keys", () => {
        for (const base of [p2pkh(), p2pkhMap()]) {
          const t1 = new Sigma(mkTx(base), 0, 0, 0).sign(privateKey).signedTx;
          const t2 = new Sigma(t1, 0, 1, 0).sign(privateKey2).signedTx;
          expectInstances(t2, [privateKey, privateKey2]);
          const t3 = new Sigma(t2, 0, 2, 0).sign(privateKey3).signedTx;
          expectInstances(t3, [privateKey, privateKey2, privateKey3]);
        }
      });

      it("replaces a dummy instance 0 in place on a 2-instance output", () => {
        const t1 = new Sigma(mkTx(p2pkhMap()), 0, 0, 0).sign(dummyKey).signedTx;
        const t2 = new Sigma(t1, 0, 1, 0).sign(privateKey2).signedTx;
        const before = t2.outputs[0].lockingScript.toBinary();

        const resign0 = new Sigma(roundTrip(t2), 0, 0, 0);
        const dataHash0 = resign0.getDataHash();
        const t3 = resign0.sign(privateKey).signedTx;
        const after = t3.outputs[0].lockingScript.toBinary();

        // replaced, not appended; same length since only the key changed
        assert.strictEqual(new Sigma(t3, 0, 0, 0).getSigInstanceCount(), 2);
        assert.strictEqual(after.length, before.length);
        // bytes before instance 0's separator are untouched
        assert.deepStrictEqual(new Sigma(t3, 0, 0, 0).getDataHash(), dataHash0);
        for (const t of [t3, roundTrip(t3)]) {
          const s0 = new Sigma(t, 0, 0, 0);
          assert.strictEqual(s0.sig?.address, privateKey.toAddress());
          assert.strictEqual(s0.verify(), true);
          // instance 1 signed the old instance 0 bytes, so it no longer verifies
          const s1 = new Sigma(t, 0, 1, 0);
          assert.strictEqual(s1.sig?.address, privateKey2.toAddress());
          assert.strictEqual(s1.verify(), false);
        }

        // re-signing the later instance afterwards makes both valid again
        const t4 = new Sigma(roundTrip(t3), 0, 1, 0).sign(privateKey2).signedTx;
        expectInstances(t4, [privateKey, privateKey2]);
      });

      it("replaces with a different algorithm and signature length", () => {
        const t1 = new Sigma(mkTx(p2pkh()), 0, 0, 0).sign(dummyKey).signedTx;
        const t2 = new Sigma(t1, 0, 0, 0).sign(privateKey, Algorithm.BRC77).signedTx;
        const parsed = new Sigma(roundTrip(t2), 0, 0, 0);
        assert.strictEqual(parsed.getSigInstanceCount(), 1);
        assert.strictEqual(parsed.sig?.algorithm, Algorithm.BRC77);
        assert.strictEqual(parsed.verify(), true);
      });

      it("throws when the instance is past the next one", () => {
        const t1 = new Sigma(mkTx(p2pkh()), 0, 0, 0).sign(privateKey).signedTx;
        assert.throws(() => new Sigma(t1, 0, 2, 0).sign(privateKey2), /cannot sign instance 2/);
        assert.throws(() => new Sigma(mkTx(p2pkh()), 0, 1, 0).sign(privateKey), /cannot sign instance 1/);
      });
    });

    describe("malformed SIGMA sections", () => {
      const hdr = [OP.OP_0, OP.OP_RETURN, ...pushStr("SIGMA"), ...pushStr("BSM")];
      const cases: Record<string, number[]> = {
        "| (01 7c) in the address slot": [...hdr, 0x01, 0x7c, ...pushStr("sig"), ...pushStr("0")],
        "OP_DUP in the address slot": [...hdr, OP.OP_DUP, ...pushStr("sig"), ...pushStr("0")],
      };
      for (const [name, bytes] of Object.entries(cases)) {
        it(`${name}: not an instance; signing appends after |`, () => {
          const base = Script.fromBinary(bytes);
          const tx = mkTx(base);
          assert.strictEqual(new Sigma(tx, 0, 0, 0).getSigInstanceCount(), 0);
          assert.strictEqual(new Sigma(tx, 0, 0, 0).sig ?? null, null);

          const { signedTx } = new Sigma(tx, 0, 0, 0).sign(privateKey);
          const signedBytes = signedTx.outputs[0].lockingScript.toBinary();
          // appended after a `|` separator, base bytes untouched
          assert.deepStrictEqual(signedBytes.slice(0, bytes.length + 2), [...bytes, 0x01, 0x7c]);

          for (const t of [signedTx, roundTrip(signedTx)]) {
            const s = new Sigma(t, 0, 0, 0);
            assert.strictEqual(s.getSigInstanceCount(), 1);
            assert.strictEqual(s.sig?.address, privateKey.toAddress());
            assert.deepStrictEqual(s.getDataHash(), new Sigma(mkTx(base), 0, 0, 0).getDataHash());
            assert.strictEqual(s.verify(), true);
          }

          // replace targets the appended section, not the malformed header
          const replaced = new Sigma(roundTrip(signedTx), 0, 0, 0).sign(privateKey2).signedTx;
          const rb = replaced.outputs[0].lockingScript.toBinary();
          assert.deepStrictEqual(rb.slice(0, bytes.length + 2), [...bytes, 0x01, 0x7c]);
          const r = new Sigma(roundTrip(replaced), 0, 0, 0);
          assert.strictEqual(r.getSigInstanceCount(), 1);
          assert.strictEqual(r.sig?.address, privateKey2.toAddress());
          assert.strictEqual(r.verify(), true);
        });
      }
    });
  });
});
