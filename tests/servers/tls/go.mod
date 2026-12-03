module pqc_compass/testserver

// go 1.24 or later: older go lines keep the pre-1.24 GODEBUG default tlsmlkem=0
// and the server would stop offering X25519MLKEM768.
go 1.24.0
