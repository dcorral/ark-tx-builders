package utexo

import (
	"github.com/btcsuite/btcd/wire"
)

type UTXO struct {
	Txid   string
	Vout   uint32
	Amount int64
	Script []byte
	RawTx  *wire.MsgTx
}

type VtxoLeaf struct {
	Amount     int64
	ExitScript []byte
}
