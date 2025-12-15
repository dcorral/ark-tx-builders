package utexo

import (
	"bytes"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/btcutil/psbt"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
)

// got this from the arkd repo
var unspendablePoint = []byte{
	0x02, 0x50, 0x92, 0x9b, 0x74, 0xc1, 0xa0, 0x49, 0x54, 0xb7, 0x8b, 0x4b, 0x60, 0x35, 0xe9, 0x7a,
	0x5e, 0x07, 0x8a, 0x5a, 0x0f, 0x28, 0xec, 0x96, 0xd5, 0x47, 0xbf, 0xee, 0x9a, 0xce, 0x80, 0x3a, 0xc0,
}

// UnspendableKey returns an unspendable public key for Taproot internal key
func UnspendableKey() *btcec.PublicKey {
	key, _ := btcec.ParsePubKey(unspendablePoint)
	return key
}

// calculateFee estimates the transaction fee in satoshis by signing the provided PSBT with dummy keys and calculating the vsize.
func calculateFee(p *psbt.Packet, feeRate int64) (int64, error) {
	dummyTx := p.UnsignedTx.Copy()
	// Use a fixed dummy key for deterministic fee calculation
	dummyPriv, _ := btcec.PrivKeyFromBytes([]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32})
	var err error
	for i := range dummyTx.TxIn {
		var prevOut *wire.TxOut
		if p.Inputs[i].NonWitnessUtxo != nil {
			prevOut = p.Inputs[i].NonWitnessUtxo.TxOut[p.UnsignedTx.TxIn[i].PreviousOutPoint.Index]
		} else {
			prevOut = p.Inputs[i].WitnessUtxo
		}
		fetcher := txscript.NewCannedPrevOutputFetcher(prevOut.PkScript, prevOut.Value)
		if txscript.IsWitnessProgram(prevOut.PkScript) {
			// witness
			sigHashes := txscript.NewTxSigHashes(dummyTx, fetcher)
			if len(p.Inputs[i].TaprootInternalKey) > 0 {
				// taproot key path
				sighash, err := txscript.CalcTaprootSignatureHash(sigHashes, txscript.SigHashDefault, dummyTx, i, fetcher)
				if err != nil {
					return 0, err
				}
				sig, err := schnorr.Sign(dummyPriv, sighash)
				if err != nil {
					return 0, err
				}
				dummyTx.TxIn[i].Witness = wire.TxWitness{sig.Serialize()}
			} else {
				// p2wpkh
				// Use fixed dummy signature for deterministic fee calculation
				dummySig := []byte{0x30, 0x45, 0x02, 0x21, 0x00, 0x8b, 0x9d, 0x1d, 0xc2, 0x6b, 0x0b, 0x76, 0x2a, 0x0c, 0x8c, 0x4f, 0x7c, 0x92, 0x1b, 0x8b, 0x5e, 0x7d, 0x4e, 0x6a, 0x0d, 0x8c, 0x1a, 0x5e, 0x7c, 0x7e, 0x6f, 0x0b, 0x02, 0x20, 0x4c, 0x0d, 0x8c, 0x1a, 0x5e, 0x7c, 0x7e, 0x6f, 0x0b, 0x76, 0x2a, 0x0c, 0x8c, 0x4f, 0x7c, 0x92, 0x1b, 0x8b, 0x5e, 0x7d, 0x4e, 0x6a, 0x0d, 0x8c, 0x1a, 0x5e, 0x7c, 0x7e, 0x6f, 0x0b}
				pubBytes := dummyPriv.PubKey().SerializeCompressed()
				dummyTx.TxIn[i].Witness = wire.TxWitness{dummySig, pubBytes}
			}
		} else {
			// legacy
			sig, err := txscript.RawTxInSignature(dummyTx, i, prevOut.PkScript, txscript.SigHashAll, dummyPriv)
			if err != nil {
				return 0, err
			}
			dummyTx.TxIn[i].SignatureScript = sig
		}
	}

	// Serialize to get exact vsize
	var buf bytes.Buffer
	err = dummyTx.Serialize(&buf)
	if err != nil {
		return 0, err
	}
	totalSize := buf.Len()
	// Check if tx has witness
	hasWitness := false
	for _, in := range dummyTx.TxIn {
		if len(in.Witness) > 0 {
			hasWitness = true
			break
		}
	}
	var vsize int
	if hasWitness {
		// Get base size without witness
		for i := range dummyTx.TxIn {
			dummyTx.TxIn[i].Witness = nil
		}
		buf.Reset()
		err = dummyTx.Serialize(&buf)
		if err != nil {
			return 0, err
		}
		baseSize := buf.Len()
		witnessSize := totalSize - baseSize
		vsize = baseSize + (witnessSize+3)/4
	} else {
		vsize = totalSize
	}
	return int64(vsize) * feeRate, nil
}
