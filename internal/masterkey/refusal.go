package masterkey

// Refusal is an error that is the caller's and not the box's: Arg names the argument that is wrong,
// and with no Arg it is the state of the key that refuses. The recon subsystem answers each as such.
type Refusal struct{ Arg, Msg string }

func (r *Refusal) Error() string { return r.Msg }
