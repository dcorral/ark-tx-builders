package utexo

import (
	"encoding/binary"
	"fmt"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/btcec/v2/schnorr/musig2"
	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/btcutil/psbt"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
)

// BuildBoardingTx builds a boarding transaction for the Ark protocol.
// It creates a Taproot output with cooperative and unilateral exit paths.
// Builds the transaction with the required funding inputs and change.
// Calculates the correct fee.
func BuildBoardingTx(
	fundingUTXO *wire.OutPoint,
	fundingAmount int64,
	fundingScript []byte,
	userPubKey *btcec.PublicKey,
	operatorPubKey *btcec.PublicKey,
	boardingAmount int64,
	// used in unilateral path of taptree
	timeoutBlocks uint32,
	changeAddress btcutil.Address,
	feeRate int64,
) (*psbt.Packet, error) {
	// TODO: validation (skipping for code clarity)

	// TR PATHS:
	// 1. COLLABORATIVE:
	// script for user + operator: checkSig(musigkey)
	opts := make([]musig2.KeyAggOption, 0)
	aggPubKey, _, _, err := musig2.AggregateKeys([]*btcec.PublicKey{userPubKey, operatorPubKey}, true, opts...)
	if err != nil {
		return nil, fmt.Errorf("Failed to aggregate keys: %w", err)
	}
	scriptCollaborative := schnorr.SerializePubKey(aggPubKey.FinalKey)

	// 2. UNILATERAL:
	// <timeout>
	// OP_CHECKSEQUENCEVERIFY
	// OP_DROP
	// checkSig(userPubKey)

	// timeout prep
	timeoutBytes := make([]byte, 4)
	binary.LittleEndian.PutUint32(timeoutBytes, timeoutBlocks)

	scriptUnilateral := append(timeoutBytes, txscript.OP_CHECKSEQUENCEVERIFY, txscript.OP_DROP)
	scriptUnilateral = append(scriptUnilateral, schnorr.SerializePubKey(userPubKey)...)

	// merge into tr tree
	leaves := []txscript.TapLeaf{
		txscript.NewBaseTapLeaf(scriptCollaborative),
		txscript.NewBaseTapLeaf(scriptUnilateral),
	}
	tapTree := txscript.AssembleTaprootScriptTree(leaves...)
	root := tapTree.RootNode.TapHash()

	// Unspendable internal key
	unspendableKey := UnspendableKey()

	// Compute the taproot output key
	taprootKey := txscript.ComputeTaprootOutputKey(unspendableKey, root[:])

	// Create the boarding output script (P2TR)
	boardingScript, err := txscript.PayToTaprootScript(taprootKey)
	if err != nil {
		return nil, fmt.Errorf("failed to create P2TR script: %w", err)
	}

	// Estimate transaction size for fee calculation
	// Rough estimate: 1 input (P2WPKH ~68 bytes witness), 1-2 outputs
	// TODO: add better fee estimation
	// Strategy, build a dummy psbt with dummy in/out and sign then get the fee and ditch dummy psbt
	estimatedSize := 150 // bytes, adjust based on actual
	estimatedFee := int64(estimatedSize) * feeRate

	// Calculate change amount
	changeAmount := fundingAmount - boardingAmount - estimatedFee

	// dust threshold, depends on the change output type
	// I'll leave this value for simplicity for now
	// TODO: adjust dust to different output types
	dust := int64(546)
	hasChange := changeAmount > dust

	// Build the transaction: version 2, locktime 0
	tx := wire.NewMsgTx(2)
	tx.LockTime = 0

	tx.AddTxIn(&wire.TxIn{
		PreviousOutPoint: *fundingUTXO,
		// enable relative timelock
		Sequence: 0xFFFFFFFD,
	})

	// Add boarding output VTXO
	tx.AddTxOut(&wire.TxOut{
		Value:    boardingAmount,
		PkScript: boardingScript,
	})

	// add change output if needed
	// boarding first, then change for deterministic output
	if hasChange {
		changeScript, err := txscript.PayToAddrScript(changeAddress)
		if err != nil {
			return nil, fmt.Errorf("failed to create change script: %w", err)
		}
		tx.AddTxOut(&wire.TxOut{
			Value:    changeAmount,
			PkScript: changeScript,
		})
	}

	// recalculate fee with actual size
	actualSize := tx.SerializeSize()
	actualFee := max(actualSize*int(feeRate), 1000) // minimum relay fee 1sat/vB

	// adjust change if necessary
	if hasChange {
		newChangeAmount := fundingAmount - boardingAmount - int64(actualFee)
		if newChangeAmount <= dust {
			// remove change output if below dust
			tx.TxOut = tx.TxOut[:1]
		} else {
			tx.TxOut[1].Value = newChangeAmount
		}
	}

	// Create PSBT
	ins := []*wire.OutPoint{fundingUTXO}
	sequences := []uint32{0xFFFFFFFD}
	ptx, err := psbt.New(ins, tx.TxOut, 2, 0, sequences)
	if err != nil {
		return nil, fmt.Errorf("failed to create PSBT: %w", err)
	}

	updater, err := psbt.NewUpdater(ptx)
	if err != nil {
		return nil, fmt.Errorf("failed to create PSBT updater: %w", err)
	}

	// Add witness utxo for funding input
	witnessUtxo := &wire.TxOut{Value: fundingAmount, PkScript: fundingScript}
	err = updater.AddInWitnessUtxo(witnessUtxo, 0)
	if err != nil {
		return nil, fmt.Errorf("failed to add witness utxo: %w", err)
	}

	return ptx, nil
}
