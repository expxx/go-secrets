# go-secrets

Go helpers for everything secret-related in a service: where its secrets
come from, keys that never leave a KMS, and its own mTLS identity.

```
go get github.com/expxx/go-secrets@latest
```

| Package | What |
| --- | --- |
| `infisical` | Infisical through one machine identity (Universal Auth): reading secrets, KMS (encrypt, decrypt, sign, verify, create and delete keys), a `crypto.Signer` whose private key stays in KMS, and the certificate manager (find a profile, sign a CSR). `IsNotFound` and `StatusCode` read API errors. |
| `mtls` | A service's TLS identity: a key made in memory, a short-lived certificate from an `Issuer`, renewed at two thirds of its life. Gives a listener's TLS config (optionally requiring client certificates), a dialer and an HTTP client that present it. |
| `dotenv` | Loading `.env` into the environment. Meant for bootstrap values only, such as how to reach Infisical. |

## Use

```go
_ = dotenv.Load() // optional: in containers the environment is passed in

// INFISICAL_URL, INFISICAL_CLIENT_ID, INFISICAL_CLIENT_SECRET,
// INFISICAL_SEC_PROJECT_ID, INFISICAL_KMS_PROJECT_ID, and optionally
// INFISICAL_SUBORG_ID.
if err := infisical.ConnectFromEnv(context.Background(), "prod"); err != nil { ... }

dbURL, err := infisical.GetSecret("DATABASE_URL", "/")
if infisical.IsNotFound(err) { ... }

issuer, err := infisical.NewIssuer(ctx, "my-app", "my-profile", "7d")
id, err := mtls.New(ctx, issuer, mtls.Options{Name: "scheduler", Hosts: hosts})
go id.Run(ctx) // renews until ctx ends

srv := &http.Server{TLSConfig: id.Server(true, nil)} // callers need a certificate
client := id.Client()                                // presents ours
```

The package-level functions in `infisical` use one process-wide `Client`. To
hold more than one, or to inject one, use `infisical.Connect` and the methods
on `*infisical.Client` instead; `infisical.New` wraps an SDK client you made
yourself, such as a fake in tests.

`mtls` does not depend on Infisical: any type with
`Sign(ctx, csrPEM) (certPEM, authoritiesPEM, error)` is an `Issuer`.

## Notes

- The Infisical SDK takes and returns Go strings, which cannot be wiped, so
  plaintext passing through KMS calls stays in freed memory until the garbage
  collector reuses it.
- A certificate profile that holds requests for approval cannot be used by
  `Issuer`: a service cannot wait for a person.
