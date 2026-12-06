package curves

import "crypto/tls"

func nilList(cfg *tls.Config) {
    cfg.CurvePreferences = nil
}

func hybridFirst() *tls.Config {
    return &tls.Config{
        CurvePreferences: []tls.CurveID{
            tls.X25519MLKEM768,
            tls.X25519,
        },
    }
}

func classicalOnly() *tls.Config {
    return &tls.Config{
        CurvePreferences: []tls.CurveID{ // btq-expect: go.tls_block
            tls.CurveP256,
        },
    }
}
