package mcp

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/kaeawc/spectra/internal/dbinspect"
	"github.com/redis/go-redis/v9"
	"go.mongodb.org/mongo-driver/v2/bson"
)

// ctMCPDbRedis is redis.json: a canned keyspace that a fake RedisRunner
// replays, the same file the Rust replay's runner reads.
type ctMCPDbRedis struct {
	ConnectError string                   `json:"connect_error,omitempty"`
	Info         map[string]string        `json:"info,omitempty"`
	InfoError    string                   `json:"info_error,omitempty"`
	Config       map[string]string        `json:"config,omitempty"`
	Scans        []ctMCPDbRedisScan       `json:"scans,omitempty"`
	Types        map[string]string        `json:"types,omitempty"`
	TypeErrors   map[string]string        `json:"type_errors,omitempty"`
	TTLs         map[string]int64         `json:"ttls,omitempty"`
	Values       map[string]ctMCPDbRedisV `json:"values,omitempty"`
	ValueErrors  map[string]string        `json:"value_errors,omitempty"`
}

// ctMCPDbRedisScan answers SCAN <cursor> MATCH <match>.
type ctMCPDbRedisScan struct {
	Match  string   `json:"match"`
	Cursor uint64   `json:"cursor"`
	Keys   []string `json:"keys,omitempty"`
	Next   uint64   `json:"next"`
	Error  string   `json:"error,omitempty"`
}

// ctMCPDbRedisV is one value in the go-redis shape of its type.
type ctMCPDbRedisV struct {
	Text   *string           `json:"text,omitempty"`
	List   []string          `json:"list,omitempty"`
	ZSet   []ctMCPDbRedisZ   `json:"zset,omitempty"`
	Hash   [][2]string       `json:"hash,omitempty"`
	Stream []ctMCPDbRedisMsg `json:"stream,omitempty"`
}

type ctMCPDbRedisZ struct {
	Score  float64 `json:"score"`
	Member string  `json:"member"`
}

type ctMCPDbRedisMsg struct {
	ID     string      `json:"id"`
	Values [][2]string `json:"values"`
}

type ctMCPDbFakeRedis struct{ s *ctMCPDbRedis }

func ctMCPDbRedisConnector(s *ctMCPDbRedis) dbinspect.RedisConnectFn {
	return func(context.Context, string) (dbinspect.RedisRunner, error) {
		if s.ConnectError != "" {
			return nil, errors.New(s.ConnectError)
		}
		return ctMCPDbFakeRedis{s}, nil
	}
}

func (r ctMCPDbFakeRedis) Info(_ context.Context, sections ...string) (string, error) {
	if r.s.InfoError != "" {
		return "", errors.New(r.s.InfoError)
	}
	text, ok := r.s.Info[strings.Join(sections, " ")]
	if !ok {
		return "", errors.New("fake: no canned INFO")
	}
	return text, nil
}

func (r ctMCPDbFakeRedis) ConfigGet(_ context.Context, param string) (map[string]string, error) {
	if _, ok := r.s.Config[param]; !ok {
		return nil, errors.New("ERR unknown command 'CONFIG'")
	}
	return r.s.Config, nil
}

func (r ctMCPDbFakeRedis) Scan(_ context.Context, cursor uint64, match string, _ int64) ([]string, uint64, error) {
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

func (r ctMCPDbFakeRedis) Type(_ context.Context, key string) (string, error) {
	if e, ok := r.s.TypeErrors[key]; ok {
		return "", errors.New(e)
	}
	if t, ok := r.s.Types[key]; ok {
		return t, nil
	}
	return "none", nil
}

func (r ctMCPDbFakeRedis) TTLSeconds(_ context.Context, key string) (int64, error) {
	if t, ok := r.s.TTLs[key]; ok {
		return t, nil
	}
	return -1, nil
}

func (r ctMCPDbFakeRedis) ReadValue(_ context.Context, key, keyType string, _ int) (any, error) {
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

func (ctMCPDbFakeRedis) Disconnect(context.Context) error { return nil }

// ctMCPDbMongo is mongo.json: a canned deployment that a fake MongoRunner
// replays, the same file the Rust replay's runner reads. Documents are JSON
// with {"$oid": hex}, {"$date": RFC 3339}, {"$int32": n}, {"$binary": hex}
// and {"$decimal": "1.50"} for the BSON types JSON lacks; other integers are
// int64 and numbers with a fraction or exponent float64.
type ctMCPDbMongo struct {
	ConnectError     string                       `json:"connect_error,omitempty"`
	Commands         []ctMCPDbMongoCmd            `json:"commands,omitempty"`
	Databases        []string                     `json:"databases,omitempty"`
	DatabasesError   string                       `json:"databases_error,omitempty"`
	Collections      map[string][]json.RawMessage `json:"collections,omitempty"`
	CollectionErrors map[string]string            `json:"collection_errors,omitempty"`
	Indexes          map[string][]json.RawMessage `json:"indexes,omitempty"`
	IndexErrors      map[string]string            `json:"index_errors,omitempty"`
	Find             map[string][]json.RawMessage `json:"find,omitempty"`
	FindErrors       map[string]string            `json:"find_errors,omitempty"`
}

// ctMCPDbMongoCmd answers RunCommand on db for the command named (and, for
// collStats, its collection).
type ctMCPDbMongoCmd struct {
	DB    string          `json:"db"`
	Name  string          `json:"name"`
	Arg   string          `json:"arg,omitempty"`
	Reply json.RawMessage `json:"reply,omitempty"`
	Error string          `json:"error,omitempty"`
}

type ctMCPDbFakeMongo struct{ s *ctMCPDbMongo }

func ctMCPDbMongoConnector(s *ctMCPDbMongo) dbinspect.MongoConnectFn {
	return func(context.Context, string) (dbinspect.MongoRunner, error) {
		if s.ConnectError != "" {
			return nil, errors.New(s.ConnectError)
		}
		return ctMCPDbFakeMongo{s}, nil
	}
}

// ctMCPDbMongoDoc decodes one canned document into the driver's normalized form.
func ctMCPDbMongoDoc(raw json.RawMessage) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	m, ok := ctMCPDbMongoValue(v).(map[string]any)
	if !ok {
		return nil, fmt.Errorf("mongo.json: %s is not a document", raw)
	}
	return m, nil
}

func ctMCPDbMongoDocs(list []json.RawMessage) ([]map[string]any, error) {
	out := make([]map[string]any, 0, len(list))
	for _, raw := range list {
		d, err := ctMCPDbMongoDoc(raw)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, nil
}

func ctMCPDbMongoValue(v any) any {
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
			t[i] = ctMCPDbMongoValue(e)
		}
		return t
	case map[string]any:
		if len(t) == 1 {
			if tagged, ok := ctMCPDbMongoTagged(t); ok {
				return tagged
			}
		}
		for k, e := range t {
			t[k] = ctMCPDbMongoValue(e)
		}
		return t
	default:
		return v
	}
}

func ctMCPDbMongoTagged(m map[string]any) (any, bool) {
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

func (r ctMCPDbFakeMongo) RunCommand(_ context.Context, db string, cmd any) (map[string]any, error) {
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
			return ctMCPDbMongoDoc(c.Reply)
		}
	}
	return nil, fmt.Errorf("(CommandNotFound) no such command: '%s'", d[0].Key)
}

func (r ctMCPDbFakeMongo) ListDatabaseNames(context.Context) ([]string, error) {
	if r.s.DatabasesError != "" {
		return nil, errors.New(r.s.DatabasesError)
	}
	return r.s.Databases, nil
}

func (r ctMCPDbFakeMongo) ListCollections(_ context.Context, db string) ([]map[string]any, error) {
	if e, ok := r.s.CollectionErrors[db]; ok {
		return nil, errors.New(e)
	}
	return ctMCPDbMongoDocs(r.s.Collections[db])
}

func (r ctMCPDbFakeMongo) ListIndexes(_ context.Context, db, coll string) ([]map[string]any, error) {
	if e, ok := r.s.IndexErrors[db+"."+coll]; ok {
		return nil, errors.New(e)
	}
	return ctMCPDbMongoDocs(r.s.Indexes[db+"."+coll])
}

func (r ctMCPDbFakeMongo) Find(_ context.Context, db, coll string, limit int) ([]map[string]any, error) {
	if e, ok := r.s.FindErrors[db+"."+coll]; ok {
		return nil, errors.New(e)
	}
	docs, err := ctMCPDbMongoDocs(r.s.Find[db+"."+coll])
	if len(docs) > limit {
		docs = docs[:limit]
	}
	return docs, err
}

func (ctMCPDbFakeMongo) Disconnect(context.Context) error { return nil }

func ctMCPDbRaw(s string) json.RawMessage { return json.RawMessage(s) }

func ctMCPDbRaws(docs ...string) []json.RawMessage {
	out := make([]json.RawMessage, len(docs))
	for i, d := range docs {
		out[i] = ctMCPDbRaw(d)
	}
	return out
}

// ctMCPDbMySQLCatalog is a MySQL 8 server: two schemas, a view, columns with
// defaults, primary/unique/plain indexes, composite foreign keys and a sample
// of every value shape the text protocol is typed into.
func ctMCPDbMySQLCatalog() *ctMCPDbConn {
	t, i := ctMCPDbText, ctMCPDbInt
	null := ctMCPDbCell("null", true)
	return &ctMCPDbConn{Queries: []ctMCPDbAnswer{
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
				{i(1), ctMCPDbCell("bytes", "dead"), ctMCPDbCell("time", "2026-08-30T12:00:00.12Z"), t("12.50"), t("<tag> & \"quotes\" — and a note longer than sixty runes, cut"), ctMCPDbCell("float", 0.5), t("18446744073709551615"), ctMCPDbCell("bytes", "05"), t(`{"a": [1, 2]}`)},
				{i(2), null, ctMCPDbCell("time", "0001-01-01T00:00:00Z"), null, t(""), ctMCPDbCell("float", 1e21), i(-9), ctMCPDbCell("bytes", ""), null},
			}},
	}}
}

func ctMCPDbMySQLWith(answers ...ctMCPDbAnswer) *ctMCPDbConn {
	c := ctMCPDbMySQLCatalog()
	c.Queries = append(append([]ctMCPDbAnswer{}, answers...), c.Queries...)
	return c
}

func ctMCPDbStr(s string) *string { return &s }

// ctMCPDbRedisServer is a Redis 7 keyspace in two logical databases with every
// value type, TTLs, a valkey INFO variant and errors per key.
func ctMCPDbRedisServer() *ctMCPDbRedis {
	return &ctMCPDbRedis{
		Info: map[string]string{
			"": "# Server\r\nredis_version:7.2.4\r\nrole:master\r\n# Memory\r\nused_memory:1048576\r\n# Clients\r\n" +
				"connected_clients:3\r\n# Keyspace\r\ndb0:keys=6,expires=1,avg_ttl=0\r\ndb10:keys=2,expires=0,avg_ttl=0\r\ndb2:keys=x\r\n",
			"keyspace": "# Keyspace\r\ndb0:keys=6,expires=1,avg_ttl=0\r\ndb10:keys=2,expires=0,avg_ttl=0\r\n",
		},
		Config: map[string]string{"maxclients": "10000"},
		Scans: []ctMCPDbRedisScan{
			{Match: "*", Cursor: 0, Keys: []string{"session:1f9acd42", "queue:jobs", "user:42:name"}, Next: 17},
			{Match: "*", Cursor: 17, Keys: []string{"session:2b8f0c11", "board", "events", "tags", "doc:9b2e4c71-5d1a-4e8f-9c3b-2a1d0e9f8c7b"}, Next: 0},
			{Match: "session:*", Cursor: 0, Keys: []string{"session:1f9acd42", "session:2b8f0c11"}, Next: 0},
		},
		Types: map[string]string{
			"session:1f9acd42": "hash", "session:2b8f0c11": "hash", "queue:jobs": "list", "user:42:name": "string",
			"board": "zset", "events": "stream", "tags": "set", "doc:9b2e4c71-5d1a-4e8f-9c3b-2a1d0e9f8c7b": "ReJSON-RL",
		},
		TTLs: map[string]int64{"session:1f9acd42": 120},
		Values: map[string]ctMCPDbRedisV{
			"session:1f9acd42": {Hash: [][2]string{{"uid", "42"}, {"ip", "<10.0.0.1>"}}},
			"queue:jobs":       {List: []string{"a", "b"}},
			"user:42:name":     {Text: ctMCPDbStr("alice & <bob>")},
			"board":            {ZSet: []ctMCPDbRedisZ{{1.5, "a"}, {2, "b"}, {1e21, "c"}}},
			"events":           {Stream: []ctMCPDbRedisMsg{{ID: "1-0", Values: [][2]string{{"f", "v"}, {"a", "b"}}}}},
			"tags":             {List: []string{}},
		},
		ValueErrors: map[string]string{"session:2b8f0c11": "WRONGTYPE Operation against a key holding the wrong kind of value"},
	}
}

func ctMCPDbRedisWith(edit func(*ctMCPDbRedis)) *ctMCPDbRedis {
	s := ctMCPDbRedisServer()
	edit(s)
	return s
}

// ctMCPDbMongoServer is a replica set with two databases: collections, a view,
// a system collection, indexes and documents with every BSON shape the
// driver hands over.
func ctMCPDbMongoServer() *ctMCPDbMongo {
	return &ctMCPDbMongo{
		Commands: []ctMCPDbMongoCmd{
			{DB: "admin", Name: "buildInfo", Reply: ctMCPDbRaw(`{"version":"7.0.12","ok":1.0}`)},
			{DB: "admin", Name: "serverStatus", Reply: ctMCPDbRaw(`{"connections":{"current":{"$int32":12},"available":838848.0},"ok":1.0}`)},
			{DB: "app", Name: "dbStats", Reply: ctMCPDbRaw(`{"collections":{"$int32":3},"dataSize":2048.0,"indexSize":{"$int32":4096},"ok":1.0}`)},
			{DB: "analytics", Name: "dbStats", Reply: ctMCPDbRaw(`{"collections":{"$int32":1},"dataSize":512,"indexSize":0,"ok":1.0}`)},
			{DB: "app", Name: "collStats", Arg: "orders", Reply: ctMCPDbRaw(`{"count":{"$int32":1500},"storageSize":8192000,"totalIndexSize":{"$int32":4096}}`)},
			{DB: "app", Name: "collStats", Arg: "users", Reply: ctMCPDbRaw(`{"count":3,"storageSize":16384.0,"totalIndexSize":0}`)},
			{DB: "analytics", Name: "collStats", Arg: "events", Error: "(Unauthorized) not authorized on analytics to execute command { collStats: \"events\" }"},
		},
		Databases: []string{"admin", "analytics", "app"},
		Collections: map[string][]json.RawMessage{
			"app": ctMCPDbRaws(`{"name":"users","type":"collection"}`, `{"name":"orders","type":"collection"}`,
				`{"name":"order_totals","type":"view"}`, `{"name":"system.views","type":"collection"}`, `{"name":"legacy"}`),
			"analytics": ctMCPDbRaws(`{"name":"events","type":"timeseries"}`),
			"admin":     ctMCPDbRaws(`{"name":"system.version","type":"collection"}`),
		},
		Indexes: map[string][]json.RawMessage{
			"app.users":  ctMCPDbRaws(`{"v":{"$int32":2},"key":{"_id":{"$int32":1}},"name":"_id_"}`, `{"v":2,"key":{"email":1,"created":-1},"name":"email_1_created_-1","unique":true}`),
			"app.orders": ctMCPDbRaws(`{"v":2,"key":{"_id":1},"name":"_id_"}`, `{"v":2,"key":{"loc":"2dsphere"},"name":"loc_2dsphere"}`),
			"app.legacy": ctMCPDbRaws(`{"v":2,"name":"no_key"}`),
		},
		Find: map[string][]json.RawMessage{
			"app.users": ctMCPDbRaws(
				`{"_id":{"$oid":"64b7f0e5c2a4d3f1a2b3c4d5"},"email":"a@example.com","age":{"$int32":41},"score":0.5,"active":true,"created":{"$date":"2026-08-30T12:00:00.12Z"},"tags":["a","<b>"],"addr":{"zip":"02139","city":"Cambridge"},"avatar":{"$binary":"dead"},"balance":{"$decimal":"12.50"}}`,
				`{"_id":{"$oid":"64b7f0e5c2a4d3f1a2b3c4d6"},"email":"b@example.com","nickname":null,"big":1e21,"n":12345678901}`,
			),
		},
	}
}

func ctMCPDbMongoWith(edit func(*ctMCPDbMongo)) *ctMCPDbMongo {
	s := ctMCPDbMongoServer()
	edit(s)
	return s
}
