package dbinspect

import (
	"context"
	"strings"
	"testing"
)

// The fail-closed net in holdsCredential has no delimiter or key-shape
// condition. Each input here leaked through an earlier, conditional net.
func TestRedactDSNUnconditionalNet(t *testing.T) {
	tests := []struct{ name, in string }{
		{"secret word right after =", "mongodb://h/?authMechanism=MONGODB-AWS&authMechanismProperties=AWS_SESSION_TOKEN:s3cret"},
		{"db2 property right after :", "jdbc:db2://h:50000/db:password=s3cret;"},
		{"dotted capital I in a key", "mongodb://h/db?tlsCert\u0130ficateKeyFilePassword=s3cret"},
		{"dotted capital I percent-encoded", "mongodb://h/db?tlsCert%C4%B0ficateKeyFilePassword=s3cret"},
		{"oracle user/password@ without jdbc", "scott/s3cret@mydb_high?TNS_ADMIN=/w"},
		{"oracle user/password@host", "scott/s3cret@h:1521/svc?x=y"},
		{"semicolon and = inside a password value", "postgres://h/db?password=s3;cret=x"},
		{"semicolon and = inside a braced value", "jdbc:sqlserver://h;password={s3;cret=x}"},
		{"kelvin sign in a key", "postgres://h/db?api_to\u212aen=s3cret"},
		{"percent-encoded at", "scott:s3cret%40h/db"},
		{"fullwidth at", "scott/s3cret\uff20h:1521/svc"},
	}
	for _, tt := range tests {
		if got := RedactDSN(tt.in); strings.TrimPrefix(got, "jdbc:") != redacted {
			t.Errorf("%s: RedactDSN(%q) = %q, want it redacted whole", tt.name, tt.in, got)
		}
	}
}

// Every input from the earlier reviews of #971 and #991, pinned: none of them
// may show its secret, and the masked forms the net keeps stay as they were.
func TestRedactDSNEarlierReviewInputs(t *testing.T) {
	tests := []struct{ in, want string }{
		{"postgres://h:5432?application_name=a@b&password=s3cret", redacted},
		{"postgres://u:s3cret@h:5432?application_name=a@b", "postgres://u:[redacted]@b"},
		{"postgres://h:5432?sslrootcert=/x@b&password=s3cret", redacted},
		{"postgres://h:5432?application_name=a@b/x&password=s3cret", redacted},
		{"jdbc:oracle:thin:scott/s3cret@(DESCRIPTION=(ADDRESS=(HOST=h)))", redacted},
		{`jdbc:oracle:thin:scott/s3cret@mydb_high?TNS_ADMIN=C:\wallet`, redacted},
		{"jdbc:oracle:thin:scott/s3cret@mydb_high?oracle.net.wallet_location=/w", "jdbc:oracle:[redacted]@mydb_high?oracle.net.wallet_location=/w"},
		{"jdbc:oracle:thin:scott/s3cret@mydb_high?TNS_ADMIN=C:/wallet", "jdbc:oracle:[redacted]@mydb_high?TNS_ADMIN=C:/wallet"},
		{"jdbc:mysql://(host=h,port=3306,password=s3cret)/db", redacted},
		{"jdbc:mysql://address=(host=h)(password=s3cret)/db", redacted},
		{"jdbc:sqlserver://h;password={s3;cret}", "jdbc:[redacted]"},
		{"jdbc:postgresql://h/db?password=a;b", "jdbc:[redacted]"},
		{"postgres://h/db?password=a;b", redacted},
		{"mongodb://u:/s3cret@h/db", redacted},
		{"redis://:12/s3cret@h", redacted},
		{"a=b:s3 c=d@/db", redacted},
		{"mongodb://h/?authMechanismProperties=SERVICE_NAME:x,AWS_SESSION_TOKEN:s3cret", redacted},
		{"host=db:5432 user=a@b.c password=s3cret", redacted},
		{"app.tenant=7 password=s3cret host=db:5432 user=ops@corp", redacted},
		{"postgres://u:s3cret@h/db", "postgres://u:[redacted]@h/db"},
		{"host=h password=s3cret dbname=d", "host=h password=[redacted] dbname=d"},
		{"app:s3cret@tcp(db)/o", "app:[redacted]@tcp(db)/o"},
		{"jdbc:sqlserver://h;password=s3cret", "jdbc:sqlserver://h;password=[redacted]"},
		{"postgres://u:s3cret@h/db?sslpassword=k3y", "postgres://u:[redacted]@h/db?sslpassword=[redacted]"},
		{"postgres://h/db?pa\u017f\u017fword=s3cret", "postgres://h/db?pa\u017f\u017fword=[redacted]"},
		{"postgres://h/db?x=1&pass%77ord=s3cret", "postgres://h/db?x=1&pass%77ord=[redacted]"},
		{"host=h password = s3cret", "host=h password=[redacted]"},
		{"jdbc:sqlserver://h;password={s3;cret}};x=y}", "jdbc:[redacted]"},
		{"jdbc:sqlserver://h;password={s3cret};databaseName=d", "jdbc:sqlserver://h;password=[redacted];databaseName=d"},
		{"jdbc:sqlserver://h;password=s3cret;databaseName=d", "jdbc:sqlserver://h;password=[redacted];databaseName=d"},
	}
	for _, tt := range tests {
		got := RedactDSN(tt.in)
		if got != tt.want {
			t.Errorf("RedactDSN(%q) = %q, want %q", tt.in, got, tt.want)
		}
		for _, s := range []string{"s3cret", "s3 c", "k3y", "a;b"} {
			if strings.Contains(got, s) {
				t.Errorf("RedactDSN(%q) = %q shows %q", tt.in, got, s)
			}
		}
	}
}

// The Rust mongo URI parser must match this text: the driver never echoes the
// query segment it could not split.
func TestConnectMongoParseErrorHidesQuery(t *testing.T) {
	_, err := ConnectMongo(context.Background(), "mongodb://h/db?tlsCertificateKeyFilePassword=s3;cret")
	if err == nil {
		t.Fatal("ConnectMongo succeeded")
	}
	want := "dbinspect: connect [redacted]: error parsing uri: invalid option"
	if err.Error() != want {
		t.Errorf("err = %q, want %q", err, want)
	}
}

// In JDBC ";" properties (SQL Server, DB2) an "&" is part of the value: a
// secret is masked to its ";" and a non-secret value keeps its "&" as written.
func TestRedactDSNJDBCPropsAmpersand(t *testing.T) {
	tests := []struct{ in, want string }{
		{"jdbc:sqlserver://h;password=s3&cret;databaseName=d", "jdbc:sqlserver://h;password=[redacted];databaseName=d"},
		{"jdbc:db2://h:50000/db:user=u;password=s3&cret;", "jdbc:db2://h:50000/db:user=u;password=[redacted];"},
		{"jdbc:sqlserver://h;applicationName=a&b;password=s3cret;databaseName=d",
			"jdbc:sqlserver://h;applicationName=a&b;password=[redacted];databaseName=d"},
	}
	for _, tt := range tests {
		got := RedactDSN(tt.in)
		if got != tt.want {
			t.Errorf("RedactDSN(%q) = %q, want %q", tt.in, got, tt.want)
		}
		for _, s := range []string{"s3", "cret"} {
			if strings.Contains(got, s) {
				t.Errorf("RedactDSN(%q) = %q shows %q", tt.in, got, s)
			}
		}
	}
}
