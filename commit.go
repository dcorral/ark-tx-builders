package utexo

import (
	"encoding/binary"
	"fmt"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/btcutil/psbt"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
)

// It creates a batch output aggregating VTXOs and a connector output for forfeit atomicity.
// Assumptions/Simplifications:
// - VTXO exit scripts are pre-validated and correct.
// - Dust amount is fixed at 546 sats.
// - Only single connector supported
// - No onchain outputs or complex change handling (Ark has more features).
// - Fee estimation is approximate.
func BuildCommitmentTx(
	operatorUTXOs []*wire.OutPoint,
	operatorAmounts []int64,
	operatorScripts [][]byte,
	boardingOutputs []*wire.OutPoint,
	boardingAmounts []int64,
	boardingScripts [][]byte,
	vtxoLeaves []VtxoLeaf,
	operatorPubKey *btcec.PublicKey,
	batchExpiry uint32,
	feeRate int64,
) (*psbt.Packet, error) {
	// TODO: validation (skipping for code clarity)

	// calculate total input amount
	totalInput := int64(0)
	for _, amt := range operatorAmounts {
		totalInput += amt
	}
	for _, amt := range boardingAmounts {
		totalInput += amt
	}

	// calculate batch and connector amounts
	batchAmount := int64(0)
	for _, leaf := range vtxoLeaves {
		batchAmount += leaf.Amount
	}

	// TODO: check connector output type and adjust
	connectorDustAmount := int64(546)

	// estimate transaction size
	// simplification: rough size estimation
	// TODO: craft dummy tx, sign, get size
	numInputs := len(operatorUTXOs) + len(boardingOutputs)
	numOutputs := 2 // batch + connector
	estimatedSize := 10 + 41*numInputs + 43*numOutputs
	estimatedFee := max(estimatedSize*int(feeRate), 200)

	totalOutput := batchAmount + connectorDustAmount + int64(estimatedFee)
	if totalInput < totalOutput {
		return nil, fmt.Errorf("insufficient input amount: %d < %d", totalInput, totalOutput)
	}

	// build batch output script
	// sweep path:
	// <batchExpiry>
	// OP_CLTV
	// OP_DROP
	// <operator pubkey>
	// OP_CHECKSIG
	expiryBytes := make([]byte, 4)
	binary.LittleEndian.PutUint32(expiryBytes, batchExpiry)
	sweepScript := append(expiryBytes, txscript.OP_CHECKLOCKTIMEVERIFY, txscript.OP_DROP)
	sweepScript = append(sweepScript, schnorr.SerializePubKey(operatorPubKey)...)
	sweepScript = append(sweepScript, txscript.OP_CHECKSIG)

	// create script tree with sweep and VTXO exit scripts
	leaves := []txscript.TapLeaf{txscript.NewBaseTapLeaf(sweepScript)}
	for _, leaf := range vtxoLeaves {
		leaves = append(leaves, txscript.NewBaseTapLeaf(leaf.ExitScript))
	}
	tapTree := txscript.AssembleTaprootScriptTree(leaves...)
	root := tapTree.RootNode.TapHash()

	// internal key for batch
	unspendableKey := operatorPubKey
	batchTaprootKey := txscript.ComputeTaprootOutputKey(unspendableKey, root[:])
	batchScript, err := txscript.PayToTaprootScript(batchTaprootKey)
	if err != nil {
		return nil, fmt.Errorf("failed to create batch P2TR script: %w", err)
	}

	// TODO: only single connector supported implement for multiple
	var connectorScript []byte
	connectorTaprootKey := txscript.ComputeTaprootOutputKey(operatorPubKey, nil) // key path only
	connectorScript, err = txscript.PayToTaprootScript(connectorTaprootKey)
	if err != nil {
		return nil, fmt.Errorf("failed to create connector P2TR script: %w", err)
	}

	// prepare outputs
	outputs := []*wire.TxOut{
		{
			Value:    batchAmount,
			PkScript: batchScript,
		},
	}
	outputs = append(outputs, &wire.TxOut{
		Value:    connectorDustAmount,
		PkScript: connectorScript,
	})

	// create psbt
	ins := append(operatorUTXOs, boardingOutputs...)
	sequences := make([]uint32, len(ins))
	for i := range sequences {
		sequences[i] = 0xFFFFFFFF
	}
	ptx, err := psbt.New(ins, outputs, 2, 0, sequences)
	if err != nil {
		return nil, fmt.Errorf("failed to create PSBT: %w", err)
	}

	updater, err := psbt.NewUpdater(ptx)
	if err != nil {
		return nil, fmt.Errorf("failed to create PSBT updater: %w", err)
	}

	// add witness utxos for operator inputs
	for i, script := range operatorScripts {
		witnessUtxo := &wire.TxOut{Value: operatorAmounts[i], PkScript: script}
		err = updater.AddInWitnessUtxo(witnessUtxo, i)
		if err != nil {
			return nil, fmt.Errorf("failed to add operator witness utxo %d: %w", i, err)
		}
	}

	// add witness utxos for boarding inputs
	for j, script := range boardingScripts {
		idx := len(operatorScripts) + j
		witnessUtxo := &wire.TxOut{Value: boardingAmounts[j], PkScript: script}
		err = updater.AddInWitnessUtxo(witnessUtxo, idx)
		if err != nil {
			return nil, fmt.Errorf("failed to add boarding witness utxo %d: %w", j, err)
		}
	}

	// recalculate fee with actual size
	actualSize := ptx.UnsignedTx.SerializeSize()
	actualFee := max(actualSize*int(feeRate), 1000)

	// adjust batch amount if necessary (since fee might be different)
	adjustedBatchAmount := batchAmount
	adjustedTotalOutput := adjustedBatchAmount + connectorDustAmount + int64(actualFee)
	if adjustedTotalOutput > totalInput {
		// reduce batch amount
		adjustedBatchAmount = totalInput - connectorDustAmount - int64(actualFee)
		if adjustedBatchAmount <= 0 {
			return nil, fmt.Errorf("cannot adjust batch amount, insufficient funds")
		}
		ptx.UnsignedTx.TxOut[0].Value = adjustedBatchAmount
	}

	return ptx, nil
}
