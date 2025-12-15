package utexo

import (
	"fmt"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcutil/psbt"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
)

func BuildForfeitTx(
	vtxoOutPoint *wire.OutPoint,
	vtxoAmount int64,
	vtxoScript []byte,
	connectorOutPoint *wire.OutPoint,
	connectorAmount int64,
	connectorScript []byte,
	operatorPubKey *btcec.PublicKey,
	feeRate int64,
) (*psbt.Packet, error) {
	// Input validation
	if vtxoOutPoint == nil || connectorOutPoint == nil {
		return nil, fmt.Errorf("VTXO and connector outpoints cannot be nil")
	}
	if vtxoAmount <= 0 || connectorAmount <= 0 {
		return nil, fmt.Errorf("VTXO and connector amounts must be positive")
	}
	if operatorPubKey == nil {
		return nil, fmt.Errorf("operator public key cannot be nil")
	}
	if feeRate <= 0 {
		return nil, fmt.Errorf("fee rate must be positive")
	}

	totalInput := vtxoAmount + connectorAmount

	// estimate transaction size
	estimatedSize := 10 + 2*41 + 1*43 // rough estimate
	estimatedFee := estimatedSize * int(feeRate)
	if estimatedFee < 1000 {
		estimatedFee = 1000
	}

	outputAmount := totalInput - int64(estimatedFee)
	if outputAmount <= 0 {
		return nil, fmt.Errorf("insufficient input for fee")
	}

	// Build output script: P2TR to operator (key path spend)
	outputKey := txscript.ComputeTaprootOutputKey(operatorPubKey, nil)
	outputScript, err := txscript.PayToTaprootScript(outputKey)
	if err != nil {
		return nil, fmt.Errorf("failed to create P2TR script: %w", err)
	}

	// Build transaction
	tx := wire.NewMsgTx(2) // version 2
	tx.LockTime = 0

	// Add inputs: VTXO first, connector second
	tx.AddTxIn(&wire.TxIn{
		PreviousOutPoint: *vtxoOutPoint,
		Sequence:         0xFFFFFFFF,
	})
	tx.AddTxIn(&wire.TxIn{
		PreviousOutPoint: *connectorOutPoint,
		Sequence:         0xFFFFFFFF,
	})

	// Add output
	tx.AddTxOut(&wire.TxOut{
		Value:    outputAmount,
		PkScript: outputScript,
	})

	// Recalculate fee with actual size
	actualSize := tx.SerializeSize()
	actualFee := actualSize * int(feeRate)
	if actualFee < 1000 {
		actualFee = 1000
	}

	// Adjust output amount if fee differs
	newOutputAmount := totalInput - int64(actualFee)
	if newOutputAmount <= 0 {
		return nil, fmt.Errorf("insufficient input after fee adjustment")
	}
	tx.TxOut[0].Value = newOutputAmount

	// Create PSBT
	ins := []*wire.OutPoint{vtxoOutPoint, connectorOutPoint}
	sequences := []uint32{0xFFFFFFFF, 0xFFFFFFFF}
	ptx, err := psbt.New(ins, tx.TxOut, 2, 0, sequences)
	if err != nil {
		return nil, fmt.Errorf("failed to create PSBT: %w", err)
	}

	updater, err := psbt.NewUpdater(ptx)
	if err != nil {
		return nil, fmt.Errorf("failed to create PSBT updater: %w", err)
	}

	// Add witness utxos
	vtxoWitnessUtxo := &wire.TxOut{Value: vtxoAmount, PkScript: vtxoScript}
	err = updater.AddInWitnessUtxo(vtxoWitnessUtxo, 0)
	if err != nil {
		return nil, fmt.Errorf("failed to add VTXO witness utxo: %w", err)
	}

	connectorWitnessUtxo := &wire.TxOut{Value: connectorAmount, PkScript: connectorScript}
	err = updater.AddInWitnessUtxo(connectorWitnessUtxo, 1)
	if err != nil {
		return nil, fmt.Errorf("failed to add connector witness utxo: %w", err)
	}

	// Set SIGHASH_ALL for both inputs
	ptx.Inputs[0].SighashType = txscript.SigHashAll
	ptx.Inputs[1].SighashType = txscript.SigHashAll

	return ptx, nil
}
