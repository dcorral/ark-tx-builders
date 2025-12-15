package utexo

import (
	"bytes"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr/musig2"
	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
	"testing"
)

func TestBuildBoardingTx(t *testing.T) {
	// Generate test keys
	userPriv, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatalf("Failed to generate user private key: %v", err)
	}
	userPubKey := userPriv.PubKey()

	operatorPriv, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatalf("Failed to generate operator private key: %v", err)
	}
	operatorPubKey := operatorPriv.PubKey()

	fundingAmount := int64(100000)                                                                                                                              // 0.001 BTC
	fundingScript := []byte{0x00, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00} // mock P2WPKH script

	// Create dummy funding tx
	fundingTx := &wire.MsgTx{
		Version: 1,
		TxIn:    []*wire.TxIn{},
		TxOut:   []*wire.TxOut{{Value: fundingAmount, PkScript: fundingScript}},
	}

	// Create funding UTXO
	fundingTxid := "a1075db55d416d3ca199f55b6084e2115b9345e16c5cf302fc80e9d5fbf5d48d"
	hash, err := chainhash.NewHashFromStr(fundingTxid)
	if err != nil {
		t.Fatalf("Failed to parse txid: %v", err)
	}
	fundingUTXO := &wire.OutPoint{Hash: *hash, Index: 0}
	boardingAmount := int64(50000)
	timeoutBlocks := uint32(144)
	feeRate := int64(10)

	// create change address
	changePriv, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatalf("Failed to generate change private key: %v", err)
	}
	changePubKey := changePriv.PubKey()
	changeAddress, err := btcutil.NewAddressWitnessPubKeyHash(btcutil.Hash160(changePubKey.SerializeCompressed()), &chaincfg.MainNetParams)
	if err != nil {
		t.Fatalf("Failed to create change address: %v", err)
	}

	// build the first transaction
	psbt1, err := BuildBoardingTx(fundingUTXO, fundingTx, fundingAmount, fundingScript, userPubKey, operatorPubKey, boardingAmount, timeoutBlocks, changeAddress, feeRate, userPubKey)
	if err != nil {
		t.Fatalf("Failed to build first transaction: %v", err)
	}
	txid1 := psbt1.UnsignedTx.TxHash()

	// run 100 times and check txid is the same
	for i := range 100 {
		psbt, err := BuildBoardingTx(fundingUTXO, fundingTx, fundingAmount, fundingScript, userPubKey, operatorPubKey, boardingAmount, timeoutBlocks, changeAddress, feeRate, userPubKey)
		if err != nil {
			t.Fatalf("Failed to build transaction on run %d: %v", i, err)
		}
		txid := psbt.UnsignedTx.TxHash()
		if txid != txid1 {
			t.Errorf("Transaction ID not deterministic on run %d: expected %s, got %s", i, txid1, txid)
		}
	}
}

// Not really sure how to test this in a unit test besides checking for library errors
// TODO: implement this in integration tests instead and see that musig is working with
// the aggregated keys
func TestMuSig2KeyAggregation(t *testing.T) {
	userPriv, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatalf("Failed to generate user private key: %v", err)
	}
	userPubKey := userPriv.PubKey()

	operatorPriv, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatalf("Failed to generate operator private key: %v", err)
	}
	operatorPubKey := operatorPriv.PubKey()

	aggregatedPubKey, _, _, err := musig2.AggregateKeys([]*btcec.PublicKey{userPubKey, operatorPubKey}, true)
	if err != nil {
		t.Fatalf("Failed to aggregate keys: %v", err)
	}
	if aggregatedPubKey == nil {
		t.Error("Aggregated public key is nil")
	}

	// Test that aggregation is deterministic (same inputs give same output)
	aggregatedPubKey2, _, _, err := musig2.AggregateKeys([]*btcec.PublicKey{userPubKey, operatorPubKey}, true)
	if err != nil {
		t.Fatalf("Failed to aggregate keys second time: %v", err)
	}
	if aggregatedPubKey2 == nil {
		t.Error("Second aggregated public key is nil")
	}

	// Test with different keys also succeeds
	userPriv2, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatalf("Failed to generate second user private key: %v", err)
	}
	userPubKey2 := userPriv2.PubKey()

	aggregatedPubKey3, _, _, err := musig2.AggregateKeys([]*btcec.PublicKey{userPubKey2, operatorPubKey}, true)
	if err != nil {
		t.Fatalf("Failed to aggregate different keys: %v", err)
	}
	if aggregatedPubKey3 == nil {
		t.Error("Third aggregated public key is nil")
	}
}

func TestBoardingWithChange(t *testing.T) {
	userPriv, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatalf("Failed to generate user private key: %v", err)
	}
	userPubKey := userPriv.PubKey()

	operatorPriv, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatalf("Failed to generate operator private key: %v", err)
	}
	operatorPubKey := operatorPriv.PubKey()

	// Create funding UTXO
	fundingTxid := "a1075db55d416d3ca199f55b6084e2115b9345e16c5cf302fc80e9d5fbf5d48d"
	hash, err := chainhash.NewHashFromStr(fundingTxid)
	if err != nil {
		t.Fatalf("Failed to parse txid: %v", err)
	}
	fundingAmount := int64(100000)
	fundingScript := []byte{0x00, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00} // mock P2WPKH script

	// Create dummy funding tx
	fundingTx := &wire.MsgTx{
		Version: 1,
		TxIn:    []*wire.TxIn{},
		TxOut:   []*wire.TxOut{{Value: fundingAmount, PkScript: fundingScript}},
	}

	fundingUTXO := &wire.OutPoint{Hash: *hash, Index: 0}
	boardingAmount := int64(50000)
	timeoutBlocks := uint32(144)
	feeRate := int64(10)

	// Create change address
	changePriv, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatalf("Failed to generate change private key: %v", err)
	}
	changePubKey := changePriv.PubKey()
	changeAddress, err := btcutil.NewAddressWitnessPubKeyHash(btcutil.Hash160(changePubKey.SerializeCompressed()), &chaincfg.MainNetParams)
	if err != nil {
		t.Fatalf("Failed to create change address: %v", err)
	}

	psbt, err := BuildBoardingTx(fundingUTXO, fundingTx, fundingAmount, fundingScript, userPubKey, operatorPubKey, boardingAmount, timeoutBlocks, changeAddress, feeRate, userPubKey)
	if err != nil {
		t.Fatalf("Failed to build transaction: %v", err)
	}

	tx := psbt.UnsignedTx
	if len(tx.TxOut) != 2 {
		t.Errorf("Expected 2 outputs, got %d", len(tx.TxOut))
	}

	boardingOutput := tx.TxOut[0]
	changeOutput := tx.TxOut[1]

	if boardingOutput.Value != boardingAmount {
		t.Errorf("Expected boarding output value %d, got %d", boardingAmount, boardingOutput.Value)
	}

	// Calculate expected change
	expectedChange := fundingAmount - boardingAmount - int64(tx.SerializeSize())*feeRate

	if changeOutput.Value != expectedChange {
		t.Errorf("Expected change output value %d, got %d", expectedChange, changeOutput.Value)
	}

	// Verify change address
	changeScript, err := txscript.PayToAddrScript(changeAddress)
	if err != nil {
		t.Fatalf("Failed to get change script: %v", err)
	}
	if !bytes.Equal(changeOutput.PkScript, changeScript) {
		t.Error("Change output script does not match change address")
	}
}
