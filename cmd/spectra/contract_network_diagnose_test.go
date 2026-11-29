package main

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/kaeawc/spectra/internal/clock"
	"github.com/kaeawc/spectra/internal/contracttest"
	"github.com/kaeawc/spectra/internal/hostos"
	"github.com/kaeawc/spectra/internal/netdiag"
	"github.com/kaeawc/spectra/internal/netstate"
	"github.com/kaeawc/spectra/internal/proc"
	"github.com/kaeawc/spectra/internal/process"
)

// ctNetDiagCerts are fixed test certificates (minted once, so recordings
// stay byte-stable) for `spectra network diagnose`: a root and an issuing
// CA, leaves that validate, expire soon, have expired, are not yet valid,
// are self-signed, carry no SAN, or come from an interception root or an
// expired intermediate.
var ctNetDiagCerts = map[string]string{
	"root": `-----BEGIN CERTIFICATE-----
MIIB8zCCAXqgAwIBAgIBATAKBggqhkjOPQQDAzBDMQswCQYDVQQGEwJVUzEVMBMG
A1UEChMMU3BlY3RyYSBUZXN0MR0wGwYDVQQDExRTcGVjdHJhIFRlc3QgUm9vdCBD
QTAeFw0yMDAxMDExMjAwMDBaFw00MDAxMDExMjAwMDBaMEMxCzAJBgNVBAYTAlVT
MRUwEwYDVQQKEwxTcGVjdHJhIFRlc3QxHTAbBgNVBAMTFFNwZWN0cmEgVGVzdCBS
b290IENBMHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEe1SJ7HDcqUElZqJngS7q75bj
22rXyUX3bjXEvaS4gYHitdqS5WgQkFyXTS3e/VkUMnXYrhLlLBPRxSE2eIxzIzk7
PC4N5Lm9PoagnHm6gtnZ2HUwRSrWoFDjaPZEkQRko0IwQDAOBgNVHQ8BAf8EBAMC
AQYwDwYDVR0TAQH/BAUwAwEB/zAdBgNVHQ4EFgQUJ/x0RbiS6JGHdUmRRi1QYA0r
XpUwCgYIKoZIzj0EAwMDZwAwZAIwWfWU/Qmj0XsX8ZhnpyqseAOJ3zaUUP3nJX6u
qTLDtzUuEVIP67F6N/M3vZkVtz0tAjBnw+TseEOZU/M1Apcg+6pVMHzOmLPnVAII
rijD/UvRVBPGIxRvDx/i5oi1i0bIvU0=
-----END CERTIFICATE-----
`,
	"issuing": `-----BEGIN CERTIFICATE-----
MIICqDCCAi+gAwIBAgIBAjAKBggqhkjOPQQDAzBDMQswCQYDVQQGEwJVUzEVMBMG
A1UEChMMU3BlY3RyYSBUZXN0MR0wGwYDVQQDExRTcGVjdHJhIFRlc3QgUm9vdCBD
QTAeFw0yMTAxMDExMjAwMDBaFw0zNTAxMDExMjAwMDBaMCkxFTATBgNVBAoTDFNw
ZWN0cmEgVGVzdDEQMA4GA1UECxMHSXNzdWluZzCCASIwDQYJKoZIhvcNAQEBBQAD
ggEPADCCAQoCggEBANar685iBWOzf2HiKc35pcl9wk81mL1bTLvTyCOCo76jEeZ7
Scb+o+YU0faWy9LANv56rUNP6mCXMMiub4CdkyC+KGUBKCV+dHaJE9CML/+8QNfK
/PyxX0mfKkmjfazacL7YiUU8W11WiQqqo5GYOuJDVwuGRKljxQ33ZZZLEyoQJvTV
mSfaGopoRXln1xpbPbjOGoZf25GdkcA/jY3F1CKnFM7coxz1vLYWQ2FgD37IrtmT
monYTRkV96kS7IdB/trzxdx62YiyB+xbb0H3Ldkzj3+2HSEbrSH+2EXwSV8/XPvA
2OSv3ezqBURWrA57I0PIfxwMFuBj9reAMW3KHzUCAwEAAaNjMGEwDgYDVR0PAQH/
BAQDAgEGMA8GA1UdEwEB/wQFMAMBAf8wHQYDVR0OBBYEFIWRATZk09aetdYrVDsd
mDgpsXSzMB8GA1UdIwQYMBaAFCf8dEW4kuiRh3VJkUYtUGANK16VMAoGCCqGSM49
BAMDA2cAMGQCMEhdqONneQRNZDLfgPY4WxYXeu9Etn2O5YtkUdjr3PuybACbEhC0
CzEFPWEYb3OtzwIwDwigTkjeNN9iv8ETTrdFeDSHirY0Oxvy3Ua6W1hYvt60zAPy
axmk703mvB1BEU8y
-----END CERTIFICATE-----
`,
	"api": `-----BEGIN CERTIFICATE-----
MIIDMzCCAhugAwIBAgIBCjANBgkqhkiG9w0BAQsFADApMRUwEwYDVQQKEwxTcGVj
dHJhIFRlc3QxEDAOBgNVBAsTB0lzc3VpbmcwHhcNMjYwNTAxMTIwMDAwWhcNMjcw
NTAxMTIwMDAwWjCBuDELMAkGA1UEBhMCVVMxDTALBgNVBAgTBE9oaW8xEDAOBgNV
BAcMB1rDvHJpY2gxEjAQBgNVBAkTCSBNYWluIFN0IDEOMAwGA1UEERMFMTIzNDUx
KTARBgNVBAoTClNlY29uZCtPcmcwFAYDVQQKEw1FeGFtcGxlLCBJbmMuMQ4wDAYD
VQQLDAUjRWRnZTEZMBcGA1UEAxMQYXBpLmV4YW1wbGUudGVzdDEOMAwGA1UEBRMF
U04tNDIwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAASWK9daNhvYcVxe/uK1oHmd
WuJ0D/c/ly/7PJ6gxcWs5u7Z4Ivsw4IKHUkbFPc436nhw5/V3Pos0LcsyA62hebj
o4GgMIGdMA4GA1UdDwEB/wQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcDATAMBgNV
HRMBAf8EAjAAMB8GA1UdIwQYMBaAFIWRATZk09aetdYrVDsdmDgpsXSzMEcGA1Ud
EQRAMD6CEGFwaS5leGFtcGxlLnRlc3SCEiouY2RuLmV4YW1wbGUudGVzdIcEwAAC
CocQIAENuAAAAAAAAAAAAAAAEDANBgkqhkiG9w0BAQsFAAOCAQEADs11pwqYhgtT
qrHuSLH6eLL8oDedeIQto7vzkuvAlphgO7H21it1WyAW8ef8TcZhEdpbWoe/A0ib
nA9eMgdq915F5lUFOo7koLibiIN957h+h6Sy/6qMSPNB+ZFE1amkMm80VblCNNwk
0YALx2k18B+el1tMRQYaHJf3LCutHqJNUWx+BnWOx2AcTR9FhkDlLLtsANTpO96i
mbwExS4fwZa1nhskNMnNjjItMlnWrbgjD5mQhAME8+eSYMxYq+faS3SzPZiP6BWD
hUIP+fU00O5xsp9mFfCQuqbYJrmMLSNUbeudWfbatcPRkHjWfqD2mIVSw8QNwPGv
KMtNjCtjsg==
-----END CERTIFICATE-----
`,
	"soon": `-----BEGIN CERTIFICATE-----
MIIDaDCCAlCgAwIBAgIBCzANBgkqhkiG9w0BAQsFADApMRUwEwYDVQQKEwxTcGVj
dHJhIFRlc3QxEDAOBgNVBAsTB0lzc3VpbmcwHhcNMjUxMjAxMTIwMDAwWhcNMjYx
MjAzMTIwMDAwWjBQMRowGAYDVQQDExFzb29uLmV4YW1wbGUudGVzdDEfMB0GCSqG
SIb3DQEJAQwQb3BzQGV4YW1wbGUudGVzdDERMA8GA1UEChMIU29vbiBPcmcwggEi
MA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQC959T58LIQCpTKFpgFLaODe92Y
duALks/4y1zKgo6WsUgPXAPAyobuNycdOJj5roE4uPLsKT1KrRpi86p8Xzd3+d5v
oytaCID5rHzM979ClX5wqHiRj4ahAEwjDV1RxSdPjjKckAl9HdtUXfqPyllYpAw1
21ZQsONXKMaguqMgycNfsanuCeIEpnmZgUNU6VhAIhpzrhzFO7Ad5YmZYjdUnZ3z
jmJcLhhLTxPcPg550yjZpaA0bp832ed6kKJR8jorVLO+8G/26WLPE8aWpHm1Yxlx
UFKuJ5M+ytG/XVW1yPv3cgFZqHXVCH48HTUW3ev0pojjJ6qytOxVVs0gClRrAgMB
AAGjdDByMA4GA1UdDwEB/wQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcDATAMBgNV
HRMBAf8EAjAAMB8GA1UdIwQYMBaAFIWRATZk09aetdYrVDsdmDgpsXSzMBwGA1Ud
EQQVMBOCEXNvb24uZXhhbXBsZS50ZXN0MA0GCSqGSIb3DQEBCwUAA4IBAQB7Um5i
JkREPAy01zxsIRq3lATEtuqae4HF4TTWnfrl0w1+UX3nKHg1aS/THhKIzCqxlUMI
9k+kaF3MlhEt6/2J11T4w95hybvBwPJbDwhe6qjUfl2G7v0I//b6VAXrkSiDkYnq
gFauL1A4xQmKArmu8vKwkwbUTvyVpfLG22lJs8S/oyjcrG6FysQHjRFLZV8Mo/8O
NYR91B3LL9sesWb9hsM1ny14Syiszj7LhpPeQpCImPzZWxQIqZC5fKUkrsqEhYV4
mUZ2zrPF+UCqv1uo5ysJWQMGjCuP1FJj/t6mMsw5fS23xL+lvC4LjGcsLIwDQzN6
VtB7+EotN92x3mbp
-----END CERTIFICATE-----
`,
	"old": `-----BEGIN CERTIFICATE-----
MIICODCCASCgAwIBAgIBDDANBgkqhkiG9w0BAQsFADApMRUwEwYDVQQKEwxTcGVj
dHJhIFRlc3QxEDAOBgNVBAsTB0lzc3VpbmcwHhcNMjUwMTAxMTIwMDAwWhcNMjYx
MDAxMTIwMDAwWjAbMRkwFwYDVQQDExBvbGQuZXhhbXBsZS50ZXN0MCowBQYDK2Vw
AyEAYnRDiG96ZGluVKJT5sUNBoj9sc3737qBnhSgxqwE4iCjczBxMA4GA1UdDwEB
/wQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcDATAMBgNVHRMBAf8EAjAAMB8GA1Ud
IwQYMBaAFIWRATZk09aetdYrVDsdmDgpsXSzMBsGA1UdEQQUMBKCEG9sZC5leGFt
cGxlLnRlc3QwDQYJKoZIhvcNAQELBQADggEBABewP/TlMjY6KaOcWJY7FZcq+6IP
X9r/UTRuvoHCkJ7D8xK3T8i+zhlE/B4FD4BzcFBkXvscDQrXOeCZXFfAXQvIhkUM
bXYlgDoVkyWcXA9IsueDCufi3oiAdcdiHxRlS1lnVP3tTn3VMOykC3CXwRFif3fF
dWcrmF3hJ+ZdYYfw20pINmaHQ3x6jfPhhxGmT0i4ev3L8NpwUhQyBzGZ2sEaPbII
I8wGrdUhy7gFPxsaPKXqBnQ69EWDz3a0sLdhXHepOJQ8fL+ZIAMdkzTo1yzT3lPJ
FMOIdMG3wV9EMEcsH/oGRUkGZk2qi7YPRkk2i+etETYZFj+V6QVC9IRqouo=
-----END CERTIFICATE-----
`,
	"future": `-----BEGIN CERTIFICATE-----
MIICbTCCAVWgAwIBAgIBDTANBgkqhkiG9w0BAQsFADApMRUwEwYDVQQKEwxTcGVj
dHJhIFRlc3QxEDAOBgNVBAsTB0lzc3VpbmcwHhcNMjcwMTAxMTIwMDAwWhcNMjgw
MTAxMTIwMDAwWjAeMRwwGgYDVQQDExNmdXR1cmUuZXhhbXBsZS50ZXN0MFkwEwYH
KoZIzj0CAQYIKoZIzj0DAQcDQgAEYZsuVjBYERO9Up4qn1mFW/Kioof2O5Fu8Ma0
t6uMu1KnFlAW3k5a5BbjN6ktcJYFGjvZf1d7Ccjae6IEq+7UxqN2MHQwDgYDVR0P
AQH/BAQDAgeAMBMGA1UdJQQMMAoGCCsGAQUFBwMBMAwGA1UdEwEB/wQCMAAwHwYD
VR0jBBgwFoAUhZEBNmTT1p611itUOx2YOCmxdLMwHgYDVR0RBBcwFYITZnV0dXJl
LmV4YW1wbGUudGVzdDANBgkqhkiG9w0BAQsFAAOCAQEAKvP4hKHa3VMBcV7AcKWG
inCQEzlc3zz2y/7npCbXHWXhPw5VqtTbxhY9xnwHzORt0/ZRvWOB/fCjAlxrxDDR
qY9pZnM9VSen16eBoBJ3Gqu4XauvBQ1Sk5DFsG6YWyKAtb9mO48NBP8EAciyyIPS
OXxUxOwi1H+yE3jQwQqx1maN2bC4IaACQ4MBwuTU7CDqJ/ZI6Drkb+WHJ2E4qSOE
anIV/llUwVZKYA+UN2Vonc5RksmbNr+udrneVmwg+x1LM29lfJ76EmN7KyQUR4ax
HiW3BSZcuvURWadl0srD3PAmFlAiA0TwHfDcyompphJqSVoTN9zyA+db8EPB0aUp
rA==
-----END CERTIFICATE-----
`,
	"selfsigned": `-----BEGIN CERTIFICATE-----
MIIBizCCATKgAwIBAgIBDjAKBggqhkjOPQQDAjAiMSAwHgYDVQQDExdzZWxmc2ln
bmVkLmV4YW1wbGUudGVzdDAeFw0yNjAxMDExMjAwMDBaFw0yNzAxMDExMjAwMDBa
MCIxIDAeBgNVBAMTF3NlbGZzaWduZWQuZXhhbXBsZS50ZXN0MFkwEwYHKoZIzj0C
AQYIKoZIzj0DAQcDQgAE2EUiYN5swNcTPHZOBwDatOuJ63GcqIKZ01KG5UC5mj2W
do5tf2kxn02tahXgFPYafiEyszyi8yk3fLDm59YMG6NZMFcwDgYDVR0PAQH/BAQD
AgeAMBMGA1UdJQQMMAoGCCsGAQUFBwMBMAwGA1UdEwEB/wQCMAAwIgYDVR0RBBsw
GYIXc2VsZnNpZ25lZC5leGFtcGxlLnRlc3QwCgYIKoZIzj0EAwIDRwAwRAIgevgz
NJXEbC5zVwAo54Ql/ga7Vv3zzIiCiMC4fIm1TGYCIDvEPvDXShneNKrEZyrUOVUh
1/wKgSz9J42b2UfP5vpe
-----END CERTIFICATE-----
`,
	"zscaler-root": `-----BEGIN CERTIFICATE-----
MIIDtzCCAp+gAwIBAgIBFDANBgkqhkiG9w0BAQsFADB9MQswCQYDVQQGEwJVUzET
MBEGA1UECBMKQ2FsaWZvcm5pYTERMA8GA1UEBxMIU2FuIEpvc2UxFTATBgNVBAoT
DFpzY2FsZXIgSW5jLjEVMBMGA1UECxMMWnNjYWxlciBJbmMuMRgwFgYDVQQDEw9a
c2NhbGVyIFJvb3QgQ0EwHhcNMTQxMjE5MTIwMDAwWhcNNDIwNTA2MTIwMDAwWjB9
MQswCQYDVQQGEwJVUzETMBEGA1UECBMKQ2FsaWZvcm5pYTERMA8GA1UEBxMIU2Fu
IEpvc2UxFTATBgNVBAoTDFpzY2FsZXIgSW5jLjEVMBMGA1UECxMMWnNjYWxlciBJ
bmMuMRgwFgYDVQQDEw9ac2NhbGVyIFJvb3QgQ0EwggEiMA0GCSqGSIb3DQEBAQUA
A4IBDwAwggEKAoIBAQChqPgi74FBN+QvgmhaFtahtnm8NoRc3Ld/G0rQ+aO9hE1J
uQC5YhO6JRsBS5UZbXTAU1V163QHQNrKjfYOKRNHV+bMuBrTZJmVtmpehLaLJItp
T5BBW0yWI3eo1tBeRpe3yFz5LY/kGBHvLIqdxS00s57j1syDvYMjB5JupR2bp+MK
wwZXNJDqV3XmmCL8K6NkTXQEWSbqri+K4USLl3Pz9OPoCAL/xvtHt1Q8+RgCjag8
fSw+QtjqE97nzmpVrjuhFVFoKVWiOWWAVJQLgdylM9oLFSLuQHgMhj7HRqWKusx8
1aI7t6TfqYQml0Esq9qwDiqJoeZylFVy0VatSUe3AgMBAAGjQjBAMA4GA1UdDwEB
/wQEAwIBBjAPBgNVHRMBAf8EBTADAQH/MB0GA1UdDgQWBBSTZNY8phGP+EiOTsDB
w5z5B4DQFTANBgkqhkiG9w0BAQsFAAOCAQEABi7JwpsdpEEhYv/LjdxwUo4orXAt
Al1Uu6xZSJ7bOC2WKcN5tkro4wixKAKY1ZSUXCAoo8xfC1FngDEzxWXquNxG4w2q
awc+6Tukvz3m5O35kNbpMSh71emWf5mT/dT6xRUHZqUBX9qgdJ81nHQaBVWpMuAu
HQWbKZ7RD36bIBNS5HlpXsyCJ9zrXmEoKbBx8Z6Sj78EDtoXYC3lpD/89q0eUHbD
YSY0z1VQGLi2kZHHuShRCLxebHclBdfiVdcximzBgz6k4gICLELa353Xrhi+YcaZ
mfrQBrcYj16fV+8mo5SboNF3cUPtyBvwDbAH6RPMWkYK62HLiWoSuLLQAw==
-----END CERTIFICATE-----
`,
	"intercept": `-----BEGIN CERTIFICATE-----
MIICxzCCAa+gAwIBAgIBFTANBgkqhkiG9w0BAQsFADB9MQswCQYDVQQGEwJVUzET
MBEGA1UECBMKQ2FsaWZvcm5pYTERMA8GA1UEBxMIU2FuIEpvc2UxFTATBgNVBAoT
DFpzY2FsZXIgSW5jLjEVMBMGA1UECxMMWnNjYWxlciBJbmMuMRgwFgYDVQQDEw9a
c2NhbGVyIFJvb3QgQ0EwHhcNMjYxMTAxMTIwMDAwWhcNMjYxMTMwMTIwMDAwWjAh
MR8wHQYDVQQDExZpbnRlcmNlcHQuZXhhbXBsZS50ZXN0MFkwEwYHKoZIzj0CAQYI
KoZIzj0DAQcDQgAEg/JJriJW+l/YRKMGDx3SfuO8Z/nTSEjSd3at+0cK4sD84SaN
rBZQdAb5f1kezswBaqQFReDl7Z2HqXWN8h89QKN5MHcwDgYDVR0PAQH/BAQDAgeA
MBMGA1UdJQQMMAoGCCsGAQUFBwMBMAwGA1UdEwEB/wQCMAAwHwYDVR0jBBgwFoAU
k2TWPKYRj/hIjk7AwcOc+QeA0BUwIQYDVR0RBBowGIIWaW50ZXJjZXB0LmV4YW1w
bGUudGVzdDANBgkqhkiG9w0BAQsFAAOCAQEALe9/by0cJ2QYl40TBhfbulQdzPZJ
xDEfa7wz/x7XAUOspC0dxfUBBYuDgxdabiRnE54fYm3VmZP2JM59gqC8/mEphf4E
CStmzecUELa42P9/mHbW+lVttgjZcIHT51FkvzXEIe5aXrPZM+6ENh3Ts32wZgEx
H6aZupXQq7Uz08bQJneHfBd4Or4LfX8xdRO0NKA5OA66K3lhQhqK3pZmLGvnYYpn
Zr3OJxEi6SSB+wpTGosNnXmCwsi4F3dIgx88SLo9I9yKHROuc+OMA1tjnbv99dmp
oG4HL3xaeDbqz0bHuY1phyCuwuFqROt3VaTsV7sNYipYz+k0E5Mqmz0o4w==
-----END CERTIFICATE-----
`,
	"old-issuing": `-----BEGIN CERTIFICATE-----
MIIB7TCCAXOgAwIBAgIBHjAKBggqhkjOPQQDAzBDMQswCQYDVQQGEwJVUzEVMBMG
A1UEChMMU3BlY3RyYSBUZXN0MR0wGwYDVQQDExRTcGVjdHJhIFRlc3QgUm9vdCBD
QTAeFw0yMTAxMDExMjAwMDBaFw0yNjA2MDExMjAwMDBaMDgxFTATBgNVBAoTDFNw
ZWN0cmEgVGVzdDEfMB0GA1UEAxMWU3BlY3RyYSBPbGQgSXNzdWluZyBDQTBZMBMG
ByqGSM49AgEGCCqGSM49AwEHA0IABPLK9VSTtELBLSLcZWG3f677bGm2S+IzW21d
6ksTk5GrdO3ZC3A1MJUx6Bbt/Oxmox6P/YfuCBSFDjWrLnQOnZajYzBhMA4GA1Ud
DwEB/wQEAwIBBjAPBgNVHRMBAf8EBTADAQH/MB0GA1UdDgQWBBS8dVsmK4cK5Bg+
ZNKJgpKij5IEGzAfBgNVHSMEGDAWgBQn/HRFuJLokYd1SZFGLVBgDStelTAKBggq
hkjOPQQDAwNoADBlAjBXYrVAyQRQVZoifOTSG6WYmnrvmKcR8g/q0ASQGd9lpzhU
IMvQgyUerf4lkhRXBrICMQD8bdq7VyRUuIEu9ZGXeuFW3shsqe2h79tIyQ5OwH5E
VQdhvFGguYpPUKWjapQylM4=
-----END CERTIFICATE-----
`,
	"legacy": `-----BEGIN CERTIFICATE-----
MIIBvDCCAWGgAwIBAgIBHzAKBggqhkjOPQQDAjA4MRUwEwYDVQQKEwxTcGVjdHJh
IFRlc3QxHzAdBgNVBAMTFlNwZWN0cmEgT2xkIElzc3VpbmcgQ0EwHhcNMjYwMTAx
MTIwMDAwWhcNMjcwMzAxMTIwMDAwWjAeMRwwGgYDVQQDExNsZWdhY3kuZXhhbXBs
ZS50ZXN0MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE/pkG3LfxnwDklCcsqGVm
Yg90c8KKNT7+PQKNBFamWlMqMElT3krtt5l4vwgiGc31hTkUIlX2d2Enpw/VALHC
kaN2MHQwDgYDVR0PAQH/BAQDAgeAMBMGA1UdJQQMMAoGCCsGAQUFBwMBMAwGA1Ud
EwEB/wQCMAAwHwYDVR0jBBgwFoAUvHVbJiuHCuQYPmTSiYKSoo+SBBswHgYDVR0R
BBcwFYITbGVnYWN5LmV4YW1wbGUudGVzdDAKBggqhkjOPQQDAgNJADBGAiEAhziq
dXsqWcjWYgjz0rVIq3TlgnWhBgY9ZKwvT/6cDpgCIQCqHkNiY/aARyg9HcBXKesQ
5uUre2okDDcZEJe0aqhnsw==
-----END CERTIFICATE-----
`,
	"cn-only": `-----BEGIN CERTIFICATE-----
MIICTjCCATagAwIBAgIBKDANBgkqhkiG9w0BAQsFADApMRUwEwYDVQQKEwxTcGVj
dHJhIFRlc3QxEDAOBgNVBAsTB0lzc3VpbmcwHhcNMjYwMTAxMTIwMDAwWhcNMjcw
NjAxMTIwMDAwWjAfMR0wGwYDVQQDExRjbi1vbmx5LmV4YW1wbGUudGVzdDBZMBMG
ByqGSM49AgEGCCqGSM49AwEHA0IABMvbQMB/u03Qi5xyrnGOSvGD74LpWqx+yFbV
AxQ1xvRj1lGNsHs2sfUDRxPOHf7rfHL8yYdNJZQCw8cpIk9/mrajVjBUMA4GA1Ud
DwEB/wQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcDATAMBgNVHRMBAf8EAjAAMB8G
A1UdIwQYMBaAFIWRATZk09aetdYrVDsdmDgpsXSzMA0GCSqGSIb3DQEBCwUAA4IB
AQAfRyqACTySbFHzu3VSq+vwx0rViLbh0EeYEMShkbftP7TiPenF6iO6MycmDOBw
UORJOglwT17SGN/jAbZ/aexLg4tkuBRHhouIj/9XxZoihDrN07fjAknkoSjC5O+S
Gk3jOuE1F3+eJhdw5rIaaPkbckj9a1gclUM7d6vpnN4QMRf3N8slXhGcVjbojFAJ
E7CWXdX4cVawfa6Pz5V+FygAQdTeIAyAvfUZKX2Mw6uMK38n6gOsHbv+00rB93Sm
45Hh85oFCf8JtZ6rsQpsDaB3IvV7E30mkfWQwlxTn9odlSoynTlwtZftmpDn4cRA
R5qvPu0SnDBeGFyi2RpsVbwY
-----END CERTIFICATE-----
`,
	"nonames": `-----BEGIN CERTIFICATE-----
MIIDETCCAfmgAwIBAgIBKTANBgkqhkiG9w0BAQsFADApMRUwEwYDVQQKEwxTcGVj
dHJhIFRlc3QxEDAOBgNVBAsTB0lzc3VpbmcwHhcNMjYwMTAxMTIwMDAwWhcNMjcw
NjAxMTIwMDAwWjAXMRUwEwYDVQQKEwxObyBOYW1lcyBMdGQwggEiMA0GCSqGSIb3
DQEBAQUAA4IBDwAwggEKAoIBAQCp0iQUdOOnifGc8J22cH5nIXXnUncx8GcIb4UN
CTRmibsftxbIHGNlgl/ByU0/Yo4flhsPhTIHuUu1bivfuk5dDZ4lD1y89hY89eBg
stoahLR+EUG62KQUT3u8EVOEF6SLLrw7dq/BvnbY5NEIoXoaToPckAmHhMny0JEP
d5GFLUSmrc+XMsx+j/WXxAgRgs+Gd9PcLfR3qggF2B+wt171G7qXbsuWvsbwW3IR
iuR684eQVgbyntjNEDyX9p5KYGMraAlY080spDCiiUMfYBfr3RpJcVLH4AFI+6oW
1CU+mNKSECsJ23U4zyLMTxntXgYt0BgNP1fN2e7fUczvQZV3AgMBAAGjVjBUMA4G
A1UdDwEB/wQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcDATAMBgNVHRMBAf8EAjAA
MB8GA1UdIwQYMBaAFIWRATZk09aetdYrVDsdmDgpsXSzMA0GCSqGSIb3DQEBCwUA
A4IBAQAFXvypIN1HgRCnm3i0idurdFAsgOxUS3lYxpTiLD6V++o0y9hfeUwQYXGO
qsYkbHtlE82tfX9hicwU/TXWUwPQ+UUdIHUBuZ9oV4V9hQnMd2CzjK/cgDJxHJfq
lWVIsFAP/JoNprHkwgMfEpSjqgRAuoy/06t8zd47kG0dd1zSQj92JwMCHdkNoMMz
+yqc60iyZfK3EeHhGgYdIg7Q+X4yRZJ4xv/CIdXNYbDp9toyZA1t6RDoyXsZ/5+I
4dkGxWmAIfU2+OtIDoplLvWi3+F7DT8qG+gAzF0C4EszWTaMJ+PYjjC9VAzUbcqg
ngy0tejzn+BFhqAFq0GTB3CovGkF
-----END CERTIFICATE-----
`,
}

// ctNetDiagHandshake is one recorded TLS handshake in case.json: a dial or
// handshake error, or the presented chain (names in ctNetDiagCerts, leaf
// first) with the negotiated version, or unverified when the handshake
// stopped at certificate verification.
type ctNetDiagHandshake struct {
	DurationMS int64    `json:"duration_ms,omitempty"`
	Error      string   `json:"error,omitempty"`
	Unverified bool     `json:"unverified,omitempty"`
	Version    uint16   `json:"version,omitempty"`
	ALPN       string   `json:"alpn,omitempty"`
	Chain      []string `json:"chain,omitempty"`
}

func ctNetDiagParse(t *testing.T, name string) *x509.Certificate {
	t.Helper()
	block, _ := pem.Decode([]byte(ctNetDiagCerts[name]))
	if block == nil {
		t.Fatalf("certificate %s: no PEM block", name)
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("certificate %s: %v", name, err)
	}
	return c
}

// ctNetDiagProber answers ProbeTLS from the recorded handshakes, explained
// against the recorded roots at the case's clock in time.Local.
type ctNetDiagProber struct {
	t          *testing.T
	handshakes map[string]ctNetDiagHandshake
	roots      []string
	now        time.Time
}

func (p ctNetDiagProber) ProbeTLS(_ context.Context, host string, port int, _ time.Duration) (netdiag.TLSProbe, error) {
	rec, ok := p.handshakes[net.JoinHostPort(host, fmt.Sprint(port))]
	if !ok {
		rec.Error = "no recorded handshake"
	}
	h := netdiag.TLSHandshake{DurationMS: rec.DurationMS, Unverified: rec.Unverified, Version: rec.Version, ALPN: rec.ALPN}
	if rec.Error != "" {
		h.Err = errors.New(rec.Error)
	}
	for _, name := range rec.Chain {
		h.Certs = append(h.Certs, ctNetDiagParse(p.t, name))
	}
	pool := x509.NewCertPool()
	for _, name := range p.roots {
		pool.AddCert(ctNetDiagParse(p.t, name))
	}
	return netdiag.ProbeFromHandshake(host, h, pool, p.now.In(time.Local)), nil
}

// ctNetDiagDialer answers DialContext from the recorded TCP outcomes: an
// error text, or a connection for "" or an address not listed.
type ctNetDiagDialer struct {
	dials map[string]string
}

func (d ctNetDiagDialer) DialContext(_ context.Context, _, address string) (net.Conn, error) {
	if msg := d.dials[address]; msg != "" {
		return nil, errors.New(msg)
	}
	a, b := net.Pipe()
	_ = b.Close()
	return a, nil
}

// ctNetDiagFake answers dig and traceroute per host (with a default) and
// everything else from static.
type ctNetDiagFake struct {
	static *proc.Fake
	dig    map[string]contractOut
	trace  map[string]contractOut
}

func (f *ctNetDiagFake) Run(ctx context.Context, cmd proc.Cmd) (proc.Result, error) {
	if len(cmd.Args) == 0 || (cmd.Name != "dig" && cmd.Name != "traceroute") {
		return f.static.Run(ctx, cmd)
	}
	host := cmd.Args[len(cmd.Args)-1]
	if cmd.Name == "dig" {
		if o, ok := f.dig[host]; ok {
			return o.resp().Result, nil
		}
		return proc.Result{Stdout: []byte(ctNetDiagDig(host, "NOERROR", 23, "192.0.2.99"))}, nil
	}
	if o, ok := f.trace[host]; ok {
		return o.resp().Result, nil
	}
	return proc.Result{Stdout: []byte(ctNetDiagTrace(host, " 1  192.168.1.1  1.234 ms  1.100 ms  1.050 ms\n 2  198.51.100.1  9.876 ms  9.500 ms  9.400 ms\n"))}, nil
}

func ctNetDiagDig(host, status string, queryMS int, addrs ...string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "\n; <<>> DiG 9.10.6 <<>> +time=2 +tries=1 %s\n;; global options: +cmd\n;; Got answer:\n", host)
	fmt.Fprintf(&b, ";; ->>HEADER<<- opcode: QUERY, status: %s, id: 4242\n;; flags: qr rd ra; QUERY: 1, ANSWER: %d, AUTHORITY: 0, ADDITIONAL: 1\n\n", status, len(addrs))
	fmt.Fprintf(&b, ";; QUESTION SECTION:\n;%s.\t\t\tIN\tA\n\n", host)
	if len(addrs) > 0 {
		b.WriteString(";; ANSWER SECTION:\n")
		for _, a := range addrs {
			fmt.Fprintf(&b, "%s.\t300\tIN\tA\t%s\n", host, a)
		}
		b.WriteString("\n")
	}
	fmt.Fprintf(&b, ";; Query time: %d msec\n;; SERVER: 192.168.1.1#53(192.168.1.1)\n;; WHEN: Mon Nov 23 04:00:00 CST 2026\n;; MSG SIZE  rcvd: 61\n\n", queryMS)
	return b.String()
}

func ctNetDiagTrace(host, hops string) string {
	return "traceroute to " + host + " (192.0.2.99), 12 hops max, 52 byte packets\n" + hops
}

// ctNetDiagSecurity is `security find-certificate -a -Z` listing the
// affected emSign root and one other certificate.
const ctNetDiagSecurity = "SHA-256 hash: 86A1ECBA089C4A8D3BBE2734C612BA341D813E043CF9E8A862CD5C57A36BBE6B\n" +
	"SHA-1 hash: 0000000000000000000000000000000000000000\nkeychain: \"/System/Library/Keychains/SystemRootCertificates.keychain\"\n" +
	"SHA-256 hash: 1111111111111111111111111111111111111111111111111111111111111111\n"

// ctNetDiagCase is one recording: the OS, the arguments, the netstate and
// tool answers, the probes, and the trust-store fixture.
type ctNetDiagCase struct {
	name       string
	os         string
	args       []string
	cmds       map[string]contractOut
	files      map[string]string
	dig        map[string]contractOut
	trace      map[string]contractOut
	dials      map[string]string
	handshakes map[string]ctNetDiagHandshake
	roots      []string
}

// ctNetDiagUsedCerts is the PEM of every certificate a case presents or
// trusts, by name.
func ctNetDiagUsedCerts(tc ctNetDiagCase) map[string]string {
	out := map[string]string{}
	for _, name := range tc.roots {
		out[name] = ctNetDiagCerts[name]
	}
	for _, h := range tc.handshakes {
		for _, name := range h.Chain {
			out[name] = ctNetDiagCerts[name]
		}
	}
	return out
}

func ctNetDiagRecord(t *testing.T, tc ctNetDiagCase) {
	t.Helper()
	defer hostos.SetForTest(contractNetKind(tc.os))()
	c := contracttest.New(t, "network-diagnose", tc.name)
	now := contractProcTime(t)
	clk := clock.NewFake(now)
	input := map[string]any{"args": tc.args, "os": tc.os, "now": contractProcNow, "tz_offset": contractProcTZ, "roots": tc.roots}
	if tc.dials != nil {
		input["dials"] = tc.dials
	}
	if tc.handshakes != nil {
		input["handshakes"] = tc.handshakes
	}
	if certs := ctNetDiagUsedCerts(tc); len(certs) > 0 {
		input["certs"] = certs
	}
	var static *proc.Fake
	var popts process.CollectOptions
	root := "/nonexistent-spectra-fixture"
	files := tc.files
	var links map[string]string
	if tc.os == "darwin" {
		listing, comm := contractProcPS(now, contractProcDarwinRows())
		static = contractProcFake(listing, comm)
	} else {
		static = proc.NewFake()
		var procFiles map[string]string
		procFiles, links = contractProcLinuxTree()
		merged := map[string]string{}
		for k, v := range procFiles {
			merged[k] = v
		}
		for k, v := range files {
			merged[k] = v
		}
		files = merged
		input["page_size"] = 4096
	}
	if files != nil {
		root = caseRoot(t, c, files)
	}
	if links != nil {
		contractProcLinks(t, root, links)
	}
	if tc.os == "darwin" {
		popts = process.CollectOptions{OS: hostos.Darwin, Now: clk.Now}
	} else {
		popts = process.CollectOptions{
			OS: hostos.Linux, Now: clk.Now, ProcFS: filepath.Join(root, "proc"), PageSize: 4096,
			LookupUser: contractProcPasswd(filepath.Join(root, "etc", "passwd")),
		}
	}
	contractInstall(static, tc.cmds)
	c.Input(t, input)
	rec := &contracttest.Recorder{Inner: &ctNetDiagFake{static: static, dig: tc.dig, trace: tc.trace}}
	popts.Runner = rec
	popts.MemoryBytes = func() uint64 { return 0 }
	popts.DetailCollector = func([]process.Info) map[int]process.Details { return nil }
	readFile := func(p string) ([]byte, error) { return os.ReadFile(filepath.Join(root, p)) }
	orig := networkDiagnose
	defer func() { networkDiagnose = orig }()
	networkDiagnose = func(ctx context.Context, opts netdiag.Options) (netdiag.Report, error) {
		opts.NetRunner = contractCmdRunner(rec)
		opts.NetHost = netstate.Host{Root: root, Getenv: func(string) string { return "" }}
		opts.ProcRunner = func(ctx context.Context, _ process.CollectOptions) []process.Info {
			return process.CollectAll(ctx, popts)
		}
		opts.Dialer = ctNetDiagDialer{dials: tc.dials}
		opts.Now = clk.Now
		opts.TLSProbe = ctNetDiagProber{t: t, handshakes: tc.handshakes, roots: tc.roots, now: now}
		opts.TrustStore = func(ctx context.Context) (netdiag.TrustStoreResult, error) {
			return netdiag.CheckTrustStore(ctx, netdiag.TrustStoreOptions{OS: contractNetKind(tc.os), ReadFile: readFile, Runner: rec})
		}
		return orig(ctx, opts)
	}
	var code int
	stdout, stderr := captureStdio(t, func() { code = dispatch(append([]string{"network", "diagnose"}, tc.args...)) })
	c.Expect(t, stdout, code)
	expectStderr(t, c, stderr)
	rec.SaveSorted(t, c)
}

// ctNetDiagTLSHosts is the explicit-target sweep: every chain and probe
// outcome, keyed by host:port.
func ctNetDiagTLSHosts() (map[string]string, map[string]ctNetDiagHandshake) {
	ok := func(chain ...string) ctNetDiagHandshake {
		return ctNetDiagHandshake{DurationMS: 42, Version: 0x0304, Chain: chain}
	}
	bad := func(chain ...string) ctNetDiagHandshake {
		return ctNetDiagHandshake{DurationMS: 37, Unverified: true, Chain: chain}
	}
	hs := map[string]ctNetDiagHandshake{
		"api.example.test:443":        ok("api", "issuing"),
		"edge.cdn.example.test:443":   ok("api", "issuing", "root"),
		"soon.example.test:8443":      {DurationMS: 1500, Version: 0x0303, Chain: []string{"soon", "issuing"}},
		"old.example.test:443":        bad("old", "issuing"),
		"future.example.test:443":     bad("future", "issuing"),
		"selfsigned.example.test:443": bad("selfsigned"),
		"intercept.example.test:443":  bad("intercept", "zscaler-root"),
		"legacy.example.test:443":     bad("legacy", "old-issuing"),
		"mismatch.example.test:443":   bad("api", "issuing"),
		"cn-only.example.test:443":    bad("cn-only", "issuing"),
		"nonames.example.test:443":    bad("nonames", "issuing"),
		"orphan.example.test:443":     bad("api"),
		"192.0.2.10:443":              ok("api", "issuing"),
		"192.0.2.11:443":              bad("api", "issuing"),
		"refused.example.test:443":    {Error: "dial tcp 192.0.2.50:443: connect: connection refused"},
		"handshake.example.test:443":  {DurationMS: 12, Error: "remote error: tls: handshake failure"},
	}
	dials := map[string]string{
		"refused.example.test:443": "dial tcp 192.0.2.50:443: connect: connection refused",
		"plain.example.test:80":    "",
		"slow.example.test:22":     "dial tcp 192.0.2.60:22: i/o timeout",
	}
	for k := range hs {
		if _, ok := dials[k]; !ok {
			dials[k] = ""
		}
	}
	return dials, hs
}

func ctNetDiagSweepArgs() []string {
	_, hs := ctNetDiagTLSHosts()
	var args []string
	for k := range hs {
		args = append(args, strings.TrimSuffix(k, ":443"))
	}
	sort.Strings(args)
	return append(args, "plain.example.test:80", "slow.example.test:22", "nodns.example.test:80")
}

func ctNetDiagNoSockets() map[string]contractOut {
	cmds := contractNetDarwinAnswers()
	cmds[contractNetConnCmd] = contractOut{stderr: "lsof: boom\n", exit: 1}
	cmds[contractNetNetstatCmd] = contractOut{stderr: "netstat: boom\n", exit: 1}
	cmds["scutil --proxy"] = contractOut{out: "<dictionary> {\n  HTTPEnable : 1\n  HTTPPort : 9480\n  HTTPProxy : gateway.zscaler.net\n}\n"}
	cmds["security find-certificate -a -Z /System/Library/Keychains/SystemRootCertificates.keychain"] = contractOut{out: ctNetDiagSecurity}
	cmds["security find-certificate -a -Z"] = contractOut{exit: 44}
	return cmds
}

func ctNetDiagSocketAnswers() map[string]contractOut {
	cmds := contractNetDarwinAnswers()
	cmds["security find-certificate -a -Z /System/Library/Keychains/SystemRootCertificates.keychain"] = contractOut{stderr: "security: boom\n", exit: 1}
	cmds["security find-certificate -a -Z"] = contractOut{out: "SHA-256 hash: 2222222222222222222222222222222222222222222222222222222222222222\n"}
	return cmds
}

func ctNetDiagCases() []ctNetDiagCase {
	dials, hs := ctNetDiagTLSHosts()
	dials["nodns.example.test:80"] = "dial tcp: lookup nodns.example.test: no such host"
	roots := []string{"root"}
	slowTrace := ctNetDiagTrace("slow.example.test", " 1  192.168.1.1  1.234 ms  1.100 ms  1.050 ms\n 2  * * *\n")
	sweep := ctNetDiagCase{
		os: "darwin", args: ctNetDiagSweepArgs(), cmds: ctNetDiagNoSockets(), files: map[string]string{"etc/hosts": contractNetHosts},
		dig: map[string]contractOut{
			"nodns.example.test":   {out: ctNetDiagDig("nodns.example.test", "NXDOMAIN", 4)},
			"slow.example.test":    {out: ctNetDiagDig("slow.example.test", "NOERROR", 812, "192.0.2.60", "192.0.2.61")},
			"refused.example.test": {stderr: "dig: couldn't get address\n", exit: 10},
		},
		trace: map[string]contractOut{
			"slow.example.test":      {out: slowTrace},
			"handshake.example.test": {stderr: "traceroute: unknown host\n", exit: 64},
		},
		dials: dials, handshakes: hs, roots: roots,
	}
	appHS := map[string]ctNetDiagHandshake{
		"142.250.80.46:443":        {DurationMS: 30, Unverified: true, Chain: []string{"api", "issuing"}},
		"142.250.80.47:443":        {DurationMS: 31, Version: 0x0304, Chain: []string{"api", "issuing"}},
		"2606:4700:4700::1111:443": {DurationMS: 25, Version: 0x0304, Chain: []string{"intercept", "zscaler-root"}},
		"104.16.0.1:443":           {DurationMS: 2400, Error: "EOF"},
		"17.253.144.10:443":        {DurationMS: 9, Unverified: true, Chain: []string{"selfsigned"}},
	}
	appDials := map[string]string{
		"142.250.80.46:443":          "",
		"142.250.80.47:443":          "",
		"[2606:4700:4700::1111]:443": "",
		"104.16.0.1:443":             "dial tcp 104.16.0.1:443: i/o timeout",
		"17.253.144.10:443":          "",
		"203.0.113.9:22":             "",
	}
	// ProbeTLS keys on the bare host; JoinHostPort brackets IPv6.
	appHS["[2606:4700:4700::1111]:443"] = appHS["2606:4700:4700::1111:443"]
	delete(appHS, "2606:4700:4700::1111:443")
	sockets := func(name string, args ...string) ctNetDiagCase {
		return ctNetDiagCase{name: name, os: "darwin", args: args, cmds: ctNetDiagSocketAnswers(), dials: appDials, handshakes: appHS, roots: roots}
	}
	linuxFiles := contractNetLinuxFiles()
	linuxFiles["etc/ssl/cert.pem"] = ctNetDiagCerts["root"] + "-----BEGIN TRUSTED CERTIFICATE-----\nAAAA\n-----END TRUSTED CERTIFICATE-----\n" + ctNetDiagCerts["issuing"]
	linuxCmds := contractNetLinuxAnswers()
	linuxCmds[contractNetConnCmd] = contractOut{stderr: "lsof: not found\n", exit: 127}
	linuxCmds[contractNetNetstatCmd] = contractOut{stderr: "netstat: not found\n", exit: 127}
	linuxDials := map[string]string{"api.example.test:443": "", "api.example.test:8443": ""}
	linuxHS := map[string]ctNetDiagHandshake{
		"api.example.test:443":  {DurationMS: 5, Version: 0x0304, Chain: []string{"api", "issuing"}},
		"api.example.test:8443": {DurationMS: 6, Unverified: true, Chain: []string{"api"}},
	}
	var out []ctNetDiagCase
	for _, mode := range []string{"json", "text"} {
		j := func(tc ctNetDiagCase) ctNetDiagCase {
			tc.name = mode + "-" + tc.name
			if mode == "json" {
				tc.args = append([]string{"--json"}, tc.args...)
			}
			return tc
		}
		s := sweep
		s.name = "sweep"
		out = append(out,
			j(s),
			j(sockets("all")),
			j(sockets("app", "--app", "/Applications/Google Chrome.app")),
			j(sockets("pid", "--pid", "730", "--ports", "443")),
			j(sockets("pid-filtered-out", "--pid", "820", "--ports", "443")),
			j(sockets("pid-host-filter", "--pid", "400", "142.250.80.47")),
			j(sockets("command", "--command", "SSH", "--timeout", "1s")),
			j(sockets("command-none", "--command", "nosuchapp", "api.example.test")),
			j(ctNetDiagCase{name: "linux", os: "linux", args: []string{"--ports", "443,8443", "api.example.test"}, cmds: linuxCmds, files: linuxFiles, dials: linuxDials, handshakes: linuxHS, roots: roots}),
			j(ctNetDiagCase{name: "linux-no-bundle", os: "linux", args: []string{"--ports", "443", "api.example.test"}, cmds: linuxCmds, files: contractNetLinuxFiles(), dials: linuxDials, handshakes: linuxHS}),
		)
	}
	flags := ctNetDiagCase{os: "darwin", cmds: ctNetDiagSocketAnswers()}
	for name, args := range map[string][]string{
		"flag-help":        {"-h"},
		"flag-unknown":     {"--nope"},
		"flag-bad-pid":     {"--pid", "abc"},
		"flag-bad-timeout": {"--timeout", "soon"},
	} {
		f := flags
		f.name, f.args = name, args
		out = append(out, f)
	}
	return out
}

// TestContractNetworkDiagnoseCases records `spectra network diagnose` (JSON
// and text) on recorded macOS and Linux network state, process tables, dig
// and traceroute answers, TCP dials and TLS handshakes whose chains are
// verified against recorded roots at a pinned clock and zone, and the host
// trust-store check. Replayed by crates/cli/tests/contract.rs.
func TestContractNetworkDiagnoseCases(t *testing.T) {
	t.Setenv("SPECTRA_DEBUG", "")
	orig := time.Local
	defer func() { time.Local = orig }()
	time.Local = time.FixedZone("TEST", contractProcTZ)
	for _, tc := range ctNetDiagCases() {
		ctNetDiagRecord(t, tc)
	}
}
