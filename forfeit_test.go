package utexo

import (
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/wire"
	"testing"
)

func TestForfeitAtomicity(t *testing.T) {
	operatorPriv, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatalf("Failed to generate operator private key: %v", err)
	}
	operatorPubKey := operatorPriv.PubKey()

	// operator utxo
	operatorTxid := "a1075db55d416d3ca199f55b6084e2115b9345e16c5cf302fc80e9d5fbf5d48d"
	hash, err := chainhash.NewHashFromStr(operatorTxid)
	if err != nil {
		t.Fatalf("Failed to parse operator txid: %v", err)
	}
	operatorUTXO := &wire.OutPoint{Hash: *hash, Index: 0}
	operatorAmount := int64(100000)
	operatorScript := []byte{0x00, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00} // mock P2WPKH script

	// boarding utxo
	boardingTxid := "b2075db55d416d3ca199f55b6084e2115b9345e16c5cf302fc80e9d5fbf5d48d"
	hash2, err := chainhash.NewHashFromStr(boardingTxid)
	if err != nil {
		t.Fatalf("Failed to parse boarding txid: %v", err)
	}
	boardingUTXO := &wire.OutPoint{Hash: *hash2, Index: 0}
	boardingAmount := int64(50000)
	boardingScript := []byte{0x00, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00} // mock P2WPKH script

	// VTXO leaves
	vtxoLeaves := []VtxoLeaf{
		{Amount: 20000, ExitScript: []byte{0x51}}, // OP_1
		{Amount: 30000, ExitScript: []byte{0x52}}, // OP_2
	}
	batchExpiry := uint32(144 * 24 * 30)

	feeRate := int64(10)

	// build commitment transaction
	commitmentPsbt, err := BuildCommitmentTx(
		[]*wire.OutPoint{operatorUTXO},
		[]int64{operatorAmount},
		[][]byte{operatorScript},
		[]*wire.OutPoint{boardingUTXO},
		[]int64{boardingAmount},
		[][]byte{boardingScript},
		vtxoLeaves,
		operatorPubKey,
		batchExpiry,
		feeRate,
	)
	if err != nil {
		t.Fatalf("Failed to build commitment transaction: %v", err)
	}
	commitmentTx := commitmentPsbt.UnsignedTx
	commitmentTxid := commitmentTx.TxHash()

	// Extract VTXO and connector outpoints from commitment tx
	vtxoOutPoint := &wire.OutPoint{Hash: commitmentTxid, Index: 0}
	connectorOutPoint := &wire.OutPoint{Hash: commitmentTxid, Index: 1}
	vtxoAmount := commitmentTx.TxOut[0].Value
	connectorAmount := commitmentTx.TxOut[1].Value

	// Mock scripts (in real scenario, these would be the actual scripts from the commitment outputs)
	vtxoScript := commitmentTx.TxOut[0].PkScript
	connectorScript := commitmentTx.TxOut[1].PkScript

	// Build forfeit transaction
	forfeitPsbt, err := BuildForfeitTx(vtxoOutPoint, vtxoAmount, vtxoScript, connectorOutPoint, connectorAmount, connectorScript, operatorPubKey, feeRate)
	if err != nil {
		t.Fatalf("Failed to build forfeit transaction: %v", err)
	}
	forfeitTx := forfeitPsbt.UnsignedTx

	// Verify atomicity: forfeit inputs reference commitment outputs
	if forfeitTx.TxIn[0].PreviousOutPoint.Hash != commitmentTxid {
		t.Errorf("Forfeit VTXO input does not reference commitment tx: expected %s, got %s", commitmentTxid, forfeitTx.TxIn[0].PreviousOutPoint.Hash)
	}
	if forfeitTx.TxIn[0].PreviousOutPoint.Index != 0 {
		t.Errorf("Forfeit VTXO input index incorrect: expected 0, got %d", forfeitTx.TxIn[0].PreviousOutPoint.Index)
	}
	if forfeitTx.TxIn[1].PreviousOutPoint.Hash != commitmentTxid {
		t.Errorf("Forfeit connector input does not reference commitment tx: expected %s, got %s", commitmentTxid, forfeitTx.TxIn[1].PreviousOutPoint.Hash)
	}
	if forfeitTx.TxIn[1].PreviousOutPoint.Index != 1 {
		t.Errorf("Forfeit connector input index incorrect: expected 1, got %d", forfeitTx.TxIn[1].PreviousOutPoint.Index)
	}

	// Verify amounts match (witness utxos set in PSBT should match commitment outputs)
	if forfeitPsbt.Inputs[0].WitnessUtxo.Value != commitmentTx.TxOut[0].Value {
		t.Errorf("Forfeit VTXO witness utxo amount mismatch: expected %d, got %d", commitmentTx.TxOut[0].Value, forfeitPsbt.Inputs[0].WitnessUtxo.Value)
	}
	if forfeitPsbt.Inputs[1].WitnessUtxo.Value != commitmentTx.TxOut[1].Value {
		t.Errorf("Forfeit connector witness utxo amount mismatch: expected %d, got %d", commitmentTx.TxOut[1].Value, forfeitPsbt.Inputs[1].WitnessUtxo.Value)
	}
}
