package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/kaeawc/spectra/internal/dbinspect"
	"github.com/redis/go-redis/v9"
	"go.mongodb.org/mongo-driver/v2/bson"
)

// ctDbRedis is redis.json: a canned keyspace that a fake RedisRunner
// replays, the same file the Rust replay's runner reads.
type ctDbRedis struct {
	ConnectError string                `json:"connect_error,omitempty"`
	Info         map[string]string     `json:"info,omitempty"`
	InfoError    string                `json:"info_error,omitempty"`
	Config       map[string]string     `json:"config,omitempty"`
	Scans        []ctDbRedisScan       `json:"scans,omitempty"`
	Types        map[string]string     `json:"types,omitempty"`
	TypeErrors   map[string]string     `json:"type_errors,omitempty"`
	TTLs         map[string]int64      `json:"ttls,omitempty"`
	Values       map[string]ctDbRedisV `json:"values,omitempty"`
	ValueErrors  map[string]string     `json:"value_errors,omitempty"`
}

// ctDbRedisScan answers SCAN <cursor> MATCH <match>.
type ctDbRedisScan struct {
	Match  string   `json:"match"`
	Cursor uint64   `json:"cursor"`
	Keys   []string `json:"keys,omitempty"`
	Next   uint64   `json:"next"`
	Error  string   `json:"error,omitempty"`
}

// ctDbRedisV is one value in the go-redis shape of its type.
type ctDbRedisV struct {
	Text   *string        `json:"text,omitempty"`
	List   []string       `json:"list,omitempty"`
	ZSet   []ctDbRedisZ   `json:"zset,omitempty"`
	Hash   [][2]string    `json:"hash,omitempty"`
	Stream []ctDbRedisMsg `json:"stream,omitempty"`
}

type ctDbRedisZ struct {
	Score  float64 `json:"score"`
	Member string  `json:"member"`
}

type ctDbRedisMsg struct {
	ID     string      `json:"id"`
	Values [][2]string `json:"values"`
}

type ctDbFakeRedis struct{ s *ctDbRedis }

func ctDbRedisConnector(s *ctDbRedis) dbinspect.RedisConnectFn {
	return func(context.Context, string) (dbinspect.RedisRunner, error) {
		if s.ConnectError != "" {
			return nil, errors.New(s.ConnectError)
		}
		return ctDbFakeRedis{s}, nil
	}
}

func (r ctDbFakeRedis) Info(_ context.Context, sections ...string) (string, error) {
	if r.s.InfoError != "" {
		return "", errors.New(r.s.InfoError)
	}
	text, ok := r.s.Info[strings.Join(sections, " ")]
	if !ok {
		return "", errors.New("fake: no canned INFO")
	}
	return text, nil
}

func (r ctDbFakeRedis) ConfigGet(_ context.Context, param string) (map[string]string, error) {
	if _, ok := r.s.Config[param]; !ok {
		return nil, errors.New("ERR unknown command 'CONFIG'")
	}
	return r.s.Config, nil
}

func (r ctDbFakeRedis) Scan(_ context.Context, cursor uint64, match string, _ int64) ([]string, uint64, error) {
	for _, sc := range r.s.Scans {
		if sc.Match == match && sc.Cursor == cursor {
			if sc.Error != "" {
				return nil, 0, errors.New(sc.Error)
			}
			return sc.Keys, sc.Next, nil
		}
	}
	return nil, 0, nil
}

func (r ctDbFakeRedis) Type(_ context.Context, key string) (string, error) {
	if e, ok := r.s.TypeErrors[key]; ok {
		return "", errors.New(e)
	}
	if t, ok := r.s.Types[key]; ok {
		return t, nil
	}
	return "none", nil
}

func (r ctDbFakeRedis) TTLSeconds(_ context.Context, key string) (int64, error) {
	if t, ok := r.s.TTLs[key]; ok {
		return t, nil
	}
	return -1, nil
}

func (r ctDbFakeRedis) ReadValue(_ context.Context, key, keyType string, _ int) (any, error) {
	if e, ok := r.s.ValueErrors[key]; ok {
		return nil, errors.New(e)
	}
	v, ok := r.s.Values[key]
	switch {
	case !ok:
		return fmt.Sprintf("(%s value not sampled)", keyType), nil
	case v.Text != nil:
		return *v.Text, nil
	case v.ZSet != nil:
		out := make([]redis.Z, len(v.ZSet))
		for i, z := range v.ZSet {
			out[i] = redis.Z{Score: z.Score, Member: z.Member}
		}
		return out, nil
	case v.Hash != nil:
		out := make([]redis.KeyValue, len(v.Hash))
		for i, kv := range v.Hash {
			out[i] = redis.KeyValue{Key: kv[0], Value: kv[1]}
		}
		return out, nil
	case v.Stream != nil:
		out := make([]redis.XMessage, len(v.Stream))
		for i, m := range v.Stream {
			values := map[string]any{}
			for _, kv := range m.Values {
				values[kv[0]] = kv[1]
			}
			out[i] = redis.XMessage{ID: m.ID, Values: values}
		}
		return out, nil
	default:
		return append([]string{}, v.List...), nil
	}
}

func (ctDbFakeRedis) Disconnect(context.Context) error { return nil }

// ctDbMongo is mongo.json: a canned deployment that a fake MongoRunner
// replays, the same file the Rust replay's runner reads. Documents are JSON
// with {"$oid": hex}, {"$date": RFC 3339}, {"$int32": n}, {"$binary": hex}
// and {"$decimal": "1.50"} for the BSON types JSON lacks; other integers are
// int64 and numbers with a fraction or exponent float64.
type ctDbMongo struct {
	ConnectError     string                       `json:"connect_error,omitempty"`
	Commands         []ctDbMongoCmd               `json:"commands,omitempty"`
	Databases        []string                     `json:"databases,omitempty"`
	DatabasesError   string                       `json:"databases_error,omitempty"`
	Collections      map[string][]json.RawMessage `json:"collections,omitempty"`
	CollectionErrors map[string]string            `json:"collection_errors,omitempty"`
	Indexes          map[string][]json.RawMessage `json:"indexes,omitempty"`
	IndexErrors      map[string]string            `json:"index_errors,omitempty"`
	Find             map[string][]json.RawMessage `json:"find,omitempty"`
	FindErrors       map[string]string            `json:"find_errors,omitempty"`
}

// ctDbMongoCmd answers RunCommand on db for the command named (and, for
// collStats, its collection).
type ctDbMongoCmd struct {
	DB    string          `json:"db"`
	Name  string          `json:"name"`
	Arg   string          `json:"arg,omitempty"`
	Reply json.RawMessage `json:"reply,omitempty"`
	Error string          `json:"error,omitempty"`
}

type ctDbFakeMongo struct{ s *ctDbMongo }

func ctDbMongoConnector(s *ctDbMongo) dbinspect.MongoConnectFn {
	return func(context.Context, string) (dbinspect.MongoRunner, error) {
		if s.ConnectError != "" {
			return nil, errors.New(s.ConnectError)
		}
		return ctDbFakeMongo{s}, nil
	}
}

// ctDbMongoDoc decodes one canned document into the driver's normalized form.
func ctDbMongoDoc(raw json.RawMessage) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	m, ok := ctDbMongoValue(v).(map[string]any)
	if !ok {
		return nil, fmt.Errorf("mongo.json: %s is not a document", raw)
	}
	return m, nil
}

func ctDbMongoDocs(list []json.RawMessage) ([]map[string]any, error) {
	out := make([]map[string]any, 0, len(list))
	for _, raw := range list {
		d, err := ctDbMongoDoc(raw)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, nil
}

func ctDbMongoValue(v any) any {
	switch t := v.(type) {
	case json.Number:
		if strings.ContainsAny(t.String(), ".eE") {
			f, _ := t.Float64()
			return f
		}
		n, _ := t.Int64()
		return n
	case []any:
		for i, e := range t {
			t[i] = ctDbMongoValue(e)
		}
		return t
	case map[string]any:
		if len(t) == 1 {
			if tagged, ok := ctDbMongoTagged(t); ok {
				return tagged
			}
		}
		for k, e := range t {
			t[k] = ctDbMongoValue(e)
		}
		return t
	default:
		return v
	}
}

func ctDbMongoTagged(m map[string]any) (any, bool) {
	for k, v := range m {
		s, _ := v.(string)
		switch k {
		case "$oid":
			id, err := bson.ObjectIDFromHex(s)
			return id, err == nil
		case "$date":
			ts, err := time.Parse(time.RFC3339Nano, s)
			return bson.NewDateTimeFromTime(ts), err == nil
		case "$int32":
			n, err := v.(json.Number).Int64()
			return int32(n), err == nil
		case "$binary":
			b, err := hex.DecodeString(s)
			return bson.Binary{Data: b}, err == nil
		case "$decimal":
			d, err := bson.ParseDecimal128(s)
			return d, err == nil
		}
	}
	return nil, false
}

func (r ctDbFakeMongo) RunCommand(_ context.Context, db string, cmd any) (map[string]any, error) {
	d, ok := cmd.(bson.D)
	if !ok || len(d) == 0 {
		return nil, errors.New("fake: bad command")
	}
	arg, _ := d[0].Value.(string)
	for _, c := range r.s.Commands {
		if c.DB == db && c.Name == d[0].Key && c.Arg == arg {
			if c.Error != "" {
				return nil, errors.New(c.Error)
			}
			return ctDbMongoDoc(c.Reply)
		}
	}
	return nil, fmt.Errorf("(CommandNotFound) no such command: '%s'", d[0].Key)
}

func (r ctDbFakeMongo) ListDatabaseNames(context.Context) ([]string, error) {
	if r.s.DatabasesError != "" {
		return nil, errors.New(r.s.DatabasesError)
	}
	return r.s.Databases, nil
}

func (r ctDbFakeMongo) ListCollections(_ context.Context, db string) ([]map[string]any, error) {
	if e, ok := r.s.CollectionErrors[db]; ok {
		return nil, errors.New(e)
	}
	return ctDbMongoDocs(r.s.Collections[db])
}

func (r ctDbFakeMongo) ListIndexes(_ context.Context, db, coll string) ([]map[string]any, error) {
	if e, ok := r.s.IndexErrors[db+"."+coll]; ok {
		return nil, errors.New(e)
	}
	return ctDbMongoDocs(r.s.Indexes[db+"."+coll])
}

func (r ctDbFakeMongo) Find(_ context.Context, db, coll string, limit int) ([]map[string]any, error) {
	if e, ok := r.s.FindErrors[db+"."+coll]; ok {
		return nil, errors.New(e)
	}
	docs, err := ctDbMongoDocs(r.s.Find[db+"."+coll])
	if len(docs) > limit {
		docs = docs[:limit]
	}
	return docs, err
}

func (ctDbFakeMongo) Disconnect(context.Context) error { return nil }

func ctDbRaw(s string) json.RawMessage { return json.RawMessage(s) }

func ctDbRaws(docs ...string) []json.RawMessage {
	out := make([]json.RawMessage, len(docs))
	for i, d := range docs {
		out[i] = ctDbRaw(d)
	}
	return out
}

// ctDbMySQLCatalog is a MySQL 8 server: two schemas, a view, columns with
// defaults, primary/unique/plain indexes, composite foreign keys and a sample
// of every value shape the text protocol is typed into.
func ctDbMySQLCatalog() *ctDbConn {
	t, i := ctDbText, ctDbInt
	null := ctDbCell("null", true)
	return &ctDbConn{Queries: []ctDbAnswer{
		{Match: "PROCESSLIST", Rows: [][]map[string]json.RawMessage{
			{t("8.4.0"), t("orders"), t("app@%"), i(52428800), i(4), i(151)},
		}},
		{Match: "@@session.transaction_read_only", Rows: [][]map[string]json.RawMessage{{i(1)}}},
		{Match: "information_schema.STATISTICS", Rows: [][]map[string]json.RawMessage{
			{t("orders"), t("invoices"), t("PRIMARY"), t("id"), i(0)},
			{t("orders"), t("invoices"), t("customer_email"), t("customer_email"), i(0)},
			{t("orders"), t("invoices"), t("idx_status_created"), t("status, created_at"), i(1)},
		}},
		// After STATISTICS: the indexes query groups by table_schema too.
		{Match: "GROUP BY table_schema", Rows: [][]map[string]json.RawMessage{
			{t("billing"), i(2)}, {t("orders"), i(9)},
		}},
		{Match: "CASE table_type", Rows: [][]map[string]json.RawMessage{
			{t("orders"), t("invoices"), t("table"), i(1200), i(4096000)},
			{t("orders"), t("invoice_totals"), t("view"), i(0), i(0)},
			{t("orders"), t("very_long_table_name_for_the_stats_column_width"), t("table"), i(3), i(1610612736)},
		}},
		{Match: "information_schema.COLUMNS", Rows: [][]map[string]json.RawMessage{
			{t("orders"), t("invoices"), t("id"), t("bigint unsigned"), t("NO"), t(""), t("PRI")},
			{t("orders"), t("invoices"), t("customer_email"), t("varchar(255)"), t("YES"), t(""), t("UNI")},
			{t("orders"), t("invoices"), t("status"), t("enum('open','paid')"), t("no"), t("open"), t("")},
			{t("orders"), t("missing"), t("ghost"), t("int"), t("YES"), t(""), t("")},
		}},
		{Match: "REFERENTIAL_CONSTRAINTS", Rows: [][]map[string]json.RawMessage{
			{t("fk_line_invoice"), t("orders"), t("invoice_lines"), t("invoice_id,line"), t("orders"), t("invoices"), t("id,line"), t("CASCADE"), t("NO ACTION")},
			{t("fk_invoice_customer"), t("orders"), t("invoices"), t("customer_id"), t("crm"), t("customers"), t("id"), t("RESTRICT"), t("SET NULL")},
		}},
		{Match: "ORDER BY (data_length", Rows: [][]map[string]json.RawMessage{
			{t("orders"), t("very_long_table_name_for_the_stats_column_width"), i(3), i(1610612736)},
			{t("orders"), t("invoices"), i(1200), i(4096000)},
		}},
		{Match: "table_schema = DATABASE()", Rows: [][]map[string]json.RawMessage{{t("orders"), t("invoices")}}},
		{Match: "WHERE table_schema = ? AND", Rows: [][]map[string]json.RawMessage{{t("billing"), t("we`ird")}}},
		{Match: "SELECT * FROM", Columns: []string{"id", "payload", "created_at", "amount", "note", "ratio", "big", "flags", "doc"},
			Rows: [][]map[string]json.RawMessage{
				{i(1), ctDbCell("bytes", "dead"), ctDbCell("time", "2026-08-30T12:00:00.12Z"), t("12.50"), t("<tag> & \"quotes\" — and a note longer than sixty runes, cut"), ctDbCell("float", 0.5), t("18446744073709551615"), ctDbCell("bytes", "05"), t(`{"a": [1, 2]}`)},
				{i(2), null, ctDbCell("time", "0001-01-01T00:00:00Z"), null, t(""), ctDbCell("float", 1e21), i(-9), ctDbCell("bytes", ""), null},
			}},
	}}
}

func ctDbMySQLWith(a ctDbAnswer) *ctDbConn {
	c := ctDbMySQLCatalog()
	c.Queries = append([]ctDbAnswer{a}, c.Queries...)
	return c
}

func ctDbStr(s string) *string { return &s }

// ctDbRedisServer is a Redis 7 keyspace in two logical databases with every
// value type, TTLs, a valkey INFO variant and errors per key.
func ctDbRedisServer() *ctDbRedis {
	return &ctDbRedis{
		Info: map[string]string{
			"": "# Server\r\nredis_version:7.2.4\r\nrole:master\r\n# Memory\r\nused_memory:1048576\r\n# Clients\r\n" +
				"connected_clients:3\r\n# Keyspace\r\ndb0:keys=6,expires=1,avg_ttl=0\r\ndb10:keys=2,expires=0,avg_ttl=0\r\ndb2:keys=x\r\n",
			"keyspace": "# Keyspace\r\ndb0:keys=6,expires=1,avg_ttl=0\r\ndb10:keys=2,expires=0,avg_ttl=0\r\n",
		},
		Config: map[string]string{"maxclients": "10000"},
		Scans: []ctDbRedisScan{
			{Match: "*", Cursor: 0, Keys: []string{"session:1f9acd42", "queue:jobs", "user:42:name"}, Next: 17},
			{Match: "*", Cursor: 17, Keys: []string{"session:2b8f0c11", "board", "events", "tags", "doc:9b2e4c71-5d1a-4e8f-9c3b-2a1d0e9f8c7b"}, Next: 0},
			{Match: "session:*", Cursor: 0, Keys: []string{"session:1f9acd42", "session:2b8f0c11"}, Next: 0},
		},
		Types: map[string]string{
			"session:1f9acd42": "hash", "session:2b8f0c11": "hash", "queue:jobs": "list", "user:42:name": "string",
			"board": "zset", "events": "stream", "tags": "set", "doc:9b2e4c71-5d1a-4e8f-9c3b-2a1d0e9f8c7b": "ReJSON-RL",
		},
		TTLs: map[string]int64{"session:1f9acd42": 120},
		Values: map[string]ctDbRedisV{
			"session:1f9acd42": {Hash: [][2]string{{"uid", "42"}, {"ip", "<10.0.0.1>"}}},
			"queue:jobs":       {List: []string{"a", "b"}},
			"user:42:name":     {Text: ctDbStr("alice & <bob>")},
			"board":            {ZSet: []ctDbRedisZ{{1.5, "a"}, {2, "b"}, {1e21, "c"}}},
			"events":           {Stream: []ctDbRedisMsg{{ID: "1-0", Values: [][2]string{{"f", "v"}, {"a", "b"}}}}},
			"tags":             {List: []string{}},
		},
		ValueErrors: map[string]string{"session:2b8f0c11": "WRONGTYPE Operation against a key holding the wrong kind of value"},
	}
}

func ctDbRedisWith(edit func(*ctDbRedis)) *ctDbRedis {
	s := ctDbRedisServer()
	edit(s)
	return s
}

// ctDbMongoServer is a replica set with two databases: collections, a view,
// a system collection, indexes and documents with every BSON shape the
// driver hands over.
func ctDbMongoServer() *ctDbMongo {
	return &ctDbMongo{
		Commands: []ctDbMongoCmd{
			{DB: "admin", Name: "buildInfo", Reply: ctDbRaw(`{"version":"7.0.12","ok":1.0}`)},
			{DB: "admin", Name: "serverStatus", Reply: ctDbRaw(`{"connections":{"current":{"$int32":12},"available":838848.0},"ok":1.0}`)},
			{DB: "app", Name: "dbStats", Reply: ctDbRaw(`{"collections":{"$int32":3},"dataSize":2048.0,"indexSize":{"$int32":4096},"ok":1.0}`)},
			{DB: "analytics", Name: "dbStats", Reply: ctDbRaw(`{"collections":{"$int32":1},"dataSize":512,"indexSize":0,"ok":1.0}`)},
			{DB: "app", Name: "collStats", Arg: "orders", Reply: ctDbRaw(`{"count":{"$int32":1500},"storageSize":8192000,"totalIndexSize":{"$int32":4096}}`)},
			{DB: "app", Name: "collStats", Arg: "users", Reply: ctDbRaw(`{"count":3,"storageSize":16384.0,"totalIndexSize":0}`)},
			{DB: "analytics", Name: "collStats", Arg: "events", Error: "(Unauthorized) not authorized on analytics to execute command { collStats: \"events\" }"},
		},
		Databases: []string{"admin", "analytics", "app"},
		Collections: map[string][]json.RawMessage{
			"app": ctDbRaws(`{"name":"users","type":"collection"}`, `{"name":"orders","type":"collection"}`,
				`{"name":"order_totals","type":"view"}`, `{"name":"system.views","type":"collection"}`, `{"name":"legacy"}`),
			"analytics": ctDbRaws(`{"name":"events","type":"timeseries"}`),
			"admin":     ctDbRaws(`{"name":"system.version","type":"collection"}`),
		},
		Indexes: map[string][]json.RawMessage{
			"app.users":  ctDbRaws(`{"v":{"$int32":2},"key":{"_id":{"$int32":1}},"name":"_id_"}`, `{"v":2,"key":{"email":1,"created":-1},"name":"email_1_created_-1","unique":true}`),
			"app.orders": ctDbRaws(`{"v":2,"key":{"_id":1},"name":"_id_"}`, `{"v":2,"key":{"loc":"2dsphere"},"name":"loc_2dsphere"}`),
			"app.legacy": ctDbRaws(`{"v":2,"name":"no_key"}`),
		},
		Find: map[string][]json.RawMessage{
			"app.users": ctDbRaws(
				`{"_id":{"$oid":"64b7f0e5c2a4d3f1a2b3c4d5"},"email":"a@example.com","age":{"$int32":41},"score":0.5,"active":true,"created":{"$date":"2026-08-30T12:00:00.12Z"},"tags":["a","<b>"],"addr":{"zip":"02139","city":"Cambridge"},"avatar":{"$binary":"dead"},"balance":{"$decimal":"12.50"}}`,
				`{"_id":{"$oid":"64b7f0e5c2a4d3f1a2b3c4d6"},"email":"b@example.com","nickname":null,"big":1e21,"n":12345678901}`,
			),
		},
	}
}

func ctDbMongoWith(edit func(*ctDbMongo)) *ctDbMongo {
	s := ctDbMongoServer()
	edit(s)
	return s
}

// TestContractDbEngineCases records `spectra db` on the MySQL catalog
// (conn.json), the Redis keyspace (redis.json) and the MongoDB deployment
// (mongo.json), in JSON and text, with their errors. Replayed by
// crates/cli/tests/contract/db.rs.
func TestContractDbEngineCases(t *testing.T) {
	const my, rd, mg = "mysql://app:pw@db/orders", "redis://:pw@cache:6379/0", "mongodb://ops:pw@mongo1:27017,mongo2:27017/app?replicaSet=rs0"
	for _, mode := range []string{"json", "text"} {
		with := func(args ...string) []string {
			if mode == "json" {
				return append(args, "--json")
			}
			return args
		}
		for _, sub := range []string{"overview", "schema", "relations", "stats"} {
			ctDbRun(t, "db", mode+"-mysql-"+sub, ctDbCase{args: with("db", sub, "--dsn", my), conn: ctDbMySQLCatalog()})
			ctDbRun(t, "db", mode+"-redis-"+sub, ctDbCase{args: with("db", sub, "--dsn", rd), redis: ctDbRedisServer()})
			ctDbRun(t, "db", mode+"-mongo-"+sub, ctDbCase{args: with("db", sub, "--dsn", mg), mongo: ctDbMongoServer()})
		}
		ctDbRun(t, "db", mode+"-mysql-sample", ctDbCase{args: append(with("db", "sample", "--dsn", "app@tcp(db)/orders"), "invoices"), conn: ctDbMySQLCatalog()})
		ctDbRun(t, "db", mode+"-mysql-sample-schema", ctDbCase{args: append(with("db", "sample", "--limit", "2", "--dsn", my), "billing.we`ird"), conn: ctDbMySQLCatalog()})
		ctDbRun(t, "db", mode+"-mysql-empty", ctDbCase{args: with("db", "schema", "--schema", "nothing", "--dsn", my), conn: &ctDbConn{Queries: []ctDbAnswer{{Match: "SELECT"}}}})
		ctDbRun(t, "db", mode+"-mysql-overview-bare", ctDbCase{args: with("db", "overview", "--dsn", my), conn: ctDbMySQLWith(ctDbAnswer{Match: "@@session", Error: "Error 1193 (HY000): Unknown system variable"})})
		ctDbRun(t, "db", mode+"-redis-sample-pattern", ctDbCase{args: append(with("db", "sample", "--dsn", rd), "session:*"), redis: ctDbRedisServer()})
		for _, key := range []string{"board", "events", "user:42:name", "tags", "queue:jobs", "doc:9b2e4c71-5d1a-4e8f-9c3b-2a1d0e9f8c7b"} {
			name := strings.SplitN(key, ":", 2)[0]
			ctDbRun(t, "db", mode+"-redis-sample-"+name, ctDbCase{args: append(with("db", "sample", "--dsn", "redis://cache/3"), key), redis: ctDbRedisServer()})
		}
		ctDbRun(t, "db", mode+"-redis-valkey", ctDbCase{args: with("db", "overview", "--dsn", "rediss://replica:6380/10"), redis: ctDbRedisWith(func(s *ctDbRedis) {
			s.Info[""] = "valkey_version:8.0.1\r\nredis_version:7.2.4\r\nrole:slave\r\nused_memory:99999999999999999999\r\nconnected_clients:-4\r\n"
			s.Config = nil
		})})
		ctDbRun(t, "db", mode+"-redis-empty", ctDbCase{args: with("db", "schema", "--dsn", rd), redis: &ctDbRedis{}})
		ctDbRun(t, "db", mode+"-mongo-sample", ctDbCase{args: append(with("db", "sample", "--dsn", mg), "users"), mongo: ctDbMongoServer()})
		ctDbRun(t, "db", mode+"-mongo-sample-qualified", ctDbCase{args: append(with("db", "sample", "--limit", "1", "--dsn", "mongodb://mongo1"), "app.users"), mongo: ctDbMongoServer()})
		ctDbRun(t, "db", mode+"-mongo-all-dbs", ctDbCase{args: with("db", "overview", "--dsn", "mongodb://mongo1"), mongo: ctDbMongoWith(func(s *ctDbMongo) {
			s.Commands = append(s.Commands, ctDbMongoCmd{DB: "admin", Name: "dbStats", Reply: ctDbRaw(`{"collections":1,"dataSize":0,"indexSize":0}`)})
		})})
		ctDbRun(t, "db", mode+"-mongo-schema-filter", ctDbCase{args: with("db", "stats", "--schema", "analytics", "--dsn", mg), mongo: ctDbMongoServer()})
	}
	errs := map[string]ctDbCase{
		"mysql-connect-error":       {args: []string{"db", "overview", "--dsn", my}, conn: &ctDbConn{ConnectError: "dbinspect: force read-only session: Error 1045 (28000): Access denied for user 'app'@'10.0.0.2' (using password: YES)"}},
		"mysql-overview-error":      {args: []string{"db", "overview", "--dsn", my}, conn: ctDbMySQLWith(ctDbAnswer{Match: "PROCESSLIST", Error: "Error 1227 (42000): Access denied; you need (at least one of) the PROCESS privilege(s)"})},
		"mysql-overview-no-rows":    {args: []string{"db", "overview", "--dsn", my}, conn: ctDbMySQLWith(ctDbAnswer{Match: "PROCESSLIST"})},
		"mysql-overview-rows-error": {args: []string{"db", "overview", "--dsn", my}, conn: ctDbMySQLWith(ctDbAnswer{Match: "PROCESSLIST", RowsError: "invalid connection"})},
		"mysql-summary-error":       {args: []string{"db", "overview", "--json", "--dsn", my}, conn: ctDbMySQLWith(ctDbAnswer{Match: "GROUP BY table_schema", Error: "invalid connection"})},
		"mysql-tables-error":        {args: []string{"db", "schema", "--dsn", my}, conn: ctDbMySQLWith(ctDbAnswer{Match: "CASE table_type", Error: "Error 1146 (42S02): Table 'information_schema.TABLES' doesn't exist"})},
		"mysql-columns-error":       {args: []string{"db", "schema", "--dsn", my}, conn: ctDbMySQLWith(ctDbAnswer{Match: "information_schema.COLUMNS", RowsError: "unexpected EOF"})},
		"mysql-indexes-error":       {args: []string{"db", "schema", "--dsn", my}, conn: ctDbMySQLWith(ctDbAnswer{Match: "information_schema.STATISTICS", Error: "i/o timeout"})},
		"mysql-relations-error":     {args: []string{"db", "relations", "--dsn", my}, conn: ctDbMySQLWith(ctDbAnswer{Match: "REFERENTIAL_CONSTRAINTS", Error: "boom"})},
		"mysql-stats-error":         {args: []string{"db", "stats", "--dsn", my}, conn: ctDbMySQLWith(ctDbAnswer{Match: "ORDER BY (data_length", RowsError: "Error 3024 (HY000): Query execution was interrupted, maximum statement execution time exceeded"})},
		"mysql-sample-not-found":    {args: []string{"db", "sample", "--dsn", my, "nope"}, conn: ctDbMySQLWith(ctDbAnswer{Match: "table_schema = DATABASE()"})},
		"mysql-sample-resolve-err":  {args: []string{"db", "sample", "--dsn", my, "a\"b"}, conn: ctDbMySQLWith(ctDbAnswer{Match: "table_schema = DATABASE()", Error: "Error 1064 (42000): syntax"})},
		"mysql-sample-resolve-rows": {args: []string{"db", "sample", "--dsn", my, "x.y"}, conn: ctDbMySQLWith(ctDbAnswer{Match: "WHERE table_schema = ? AND", RowsError: "conn reset"})},
		"mysql-sample-query-error":  {args: []string{"db", "sample", "--dsn", my, "invoices"}, conn: ctDbMySQLWith(ctDbAnswer{Match: "SELECT * FROM", Error: "Error 1142 (42000): SELECT command denied to user 'app'@'%' for table 'invoices'"})},
		"mysql-env-dsn":             {args: []string{"db", "relations"}, env: map[string]string{"DATABASE_URL": "app:pw@unix(/tmp/mysql.sock)/orders"}, conn: ctDbMySQLCatalog()},
		"redis-connect-error":       {args: []string{"db", "overview", "--dsn", rd}, redis: &ctDbRedis{ConnectError: "dbinspect: ping redis://:[redacted]@cache:6379/0: WRONGPASS invalid username-password pair or user is disabled."}},
		"redis-info-error":          {args: []string{"db", "overview", "--dsn", rd}, redis: &ctDbRedis{InfoError: "NOPERM this user has no permissions to run the 'info' command"}},
		"redis-stats-error":         {args: []string{"db", "stats", "--dsn", rd}, redis: &ctDbRedis{InfoError: "i/o timeout"}},
		"redis-scan-error":          {args: []string{"db", "schema", "--dsn", rd}, redis: ctDbRedisWith(func(s *ctDbRedis) { s.Scans[1].Error = "LOADING Redis is loading the dataset in memory" })},
		"redis-sample-no-match":     {args: []string{"db", "sample", "--dsn", rd, "nothing:[0-9]?"}, redis: ctDbRedisServer()},
		"redis-sample-missing":      {args: []string{"db", "sample", "--dsn", rd, "gone"}, redis: ctDbRedisServer()},
		"redis-sample-type-error":   {args: []string{"db", "sample", "--dsn", rd, "user:42:name"}, redis: ctDbRedisWith(func(s *ctDbRedis) { s.TypeErrors = map[string]string{"user:42:name": "NOPERM no TYPE"} })},
		"redis-relations-error":     {args: []string{"db", "relations", "--dsn", rd}, redis: &ctDbRedis{ConnectError: "dbinspect: parse dsn redis://:[redacted]@cache:6379/0: redis: invalid URL"}},
		"redis-json-sample-limit":   {args: []string{"db", "sample", "--json", "--limit", "1", "--dsn", rd, "session:*"}, redis: ctDbRedisServer()},
		"mongo-connect-error":       {args: []string{"db", "overview", "--dsn", mg}, mongo: &ctDbMongo{ConnectError: "dbinspect: ping mongodb://ops:[redacted]@mongo1:27017,mongo2:27017/app?replicaSet=rs0: server selection error: context deadline exceeded"}},
		"mongo-list-dbs-error":      {args: []string{"db", "schema", "--dsn", "mongodb://mongo1/"}, mongo: ctDbMongoWith(func(s *ctDbMongo) { s.DatabasesError = "(Unauthorized) command listDatabases requires authentication" })},
		"mongo-dbstats-error":       {args: []string{"db", "overview", "--dsn", mg}, mongo: ctDbMongoWith(func(s *ctDbMongo) { s.Commands = s.Commands[:2] })},
		"mongo-no-server-facts":     {args: []string{"db", "overview", "--json", "--dsn", mg}, mongo: ctDbMongoWith(func(s *ctDbMongo) { s.Commands = s.Commands[2:3] })},
		"mongo-collections-error":   {args: []string{"db", "schema", "--dsn", mg}, mongo: ctDbMongoWith(func(s *ctDbMongo) { s.CollectionErrors = map[string]string{"app": "(Unauthorized) not authorized"} })},
		"mongo-indexes-error":       {args: []string{"db", "schema", "--dsn", mg}, mongo: ctDbMongoWith(func(s *ctDbMongo) { s.IndexErrors = map[string]string{"app.orders": "connection reset"} })},
		"mongo-stats-error":         {args: []string{"db", "stats", "--dsn", mg}, mongo: ctDbMongoWith(func(s *ctDbMongo) { s.CollectionErrors = map[string]string{"app": "boom"} })},
		"mongo-sample-needs-db":     {args: []string{"db", "sample", "--dsn", "mongodb://mongo1", "users"}, mongo: ctDbMongoServer()},
		"mongo-sample-not-found":    {args: []string{"db", "sample", "--dsn", mg, "nope"}, mongo: ctDbMongoServer()},
		"mongo-sample-resolve-err":  {args: []string{"db", "sample", "--dsn", mg, "x.y"}, mongo: ctDbMongoWith(func(s *ctDbMongo) { s.CollectionErrors = map[string]string{"x": "(Unauthorized) no"} })},
		"mongo-sample-find-error": {args: []string{"db", "sample", "--dsn", mg, "users"}, mongo: ctDbMongoWith(func(s *ctDbMongo) {
			s.FindErrors = map[string]string{"app.users": "(QueryExceededMemoryLimitNoDiskUseAllowed) too big"}
		})},
		"mongo-sample-empty": {args: []string{"db", "sample", "--json", "--dsn", mg, "orders"}, mongo: ctDbMongoServer()},
	}
	for name, tc := range errs {
		ctDbRun(t, "db", name, tc)
	}
}
