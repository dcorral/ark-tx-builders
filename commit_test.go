package utexo

import (
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/wire"
	"testing"
)

func TestCommitmentSighashStability(t *testing.T) {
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
		{Amount: 20000, ExitScript: []byte{0x51}}, // valid scripts
		{Amount: 30000, ExitScript: []byte{0x52}},
	}
	connectorCount := 1
	batchExpiry := uint32(144 * 24 * 30)
	feeRate := int64(10)

	// Build the first transaction
	psbt1, err := BuildCommitmentTx(
		[]*wire.OutPoint{operatorUTXO},
		[]int64{operatorAmount},
		[][]byte{operatorScript},
		[]*wire.OutPoint{boardingUTXO},
		[]int64{boardingAmount},
		[][]byte{boardingScript},
		vtxoLeaves,
		connectorCount,
		operatorPubKey,
		batchExpiry,
		feeRate,
	)
	if err != nil {
		t.Fatalf("Failed to build first transaction: %v", err)
	}
	txid1 := psbt1.UnsignedTx.TxHash()

	// Run 100 times and check txid is the same
	for i := range 100 {
		psbt, err := BuildCommitmentTx(
			[]*wire.OutPoint{operatorUTXO},
			[]int64{operatorAmount},
			[][]byte{operatorScript},
			[]*wire.OutPoint{boardingUTXO},
			[]int64{boardingAmount},
			[][]byte{boardingScript},
			vtxoLeaves,
			connectorCount,
			operatorPubKey,
			batchExpiry,
			feeRate,
		)
		if err != nil {
			t.Fatalf("Failed to build transaction on run %d: %v", i, err)
		}
		txid := psbt.UnsignedTx.TxHash()
		if txid != txid1 {
			t.Errorf("Transaction ID not deterministic on run %d: expected %s, got %s", i, txid1, txid)
		}
	}
}
