package source

import (
	"os"
	"path/filepath"
	"testing"
)

// fuzzRecordCap stops a parse after this many records: specs multiply
// operations by servers and examples, and the count is not what is under test.
const fuzzRecordCap = 200

// FuzzParseFile feeds one file to every registered input format, the way an
// imported file reaches them, then to content detection.
func FuzzParseFile(f *testing.F) {
	for _, s := range []string{
		"",
		"http://h/a?b=c\n# x\nh:99999\n[::1]\n//\n",
		"curl -X POST 'http://h/a' -H 'A: b' -d a=b --data-urlencode 'x@/nonexistent' -F 'f=@/nonexistent' -u a:b\ncurl \"unclosed",
		"POST /a HTTP/1.1\r\nHost: h\r\nContent-Length: 3\r\n\r\nabc\r\n======================================================\r\nHTTP/1.1 200 OK\r\n\r\nok",
		`<?xml version="1.0"?><items><item><url>http://h/</url><host ip="1.1.1.1">h</host><port>-1</port><protocol>http</protocol><request base64="true">R0VUIC8gSFRUUC8xLjENCkhvc3Q6IGgNCg0K</request><response base64="true">!!</response></item></items>`,
		`{"log":{"version":"1.2","entries":[{"request":{"method":"GET","url":"http://h/a","headers":[{"name":"A","value":"b"}],"postData":{"text":"YQ==","encoding":"base64","params":[{"name":"f","fileName":"x"}]}},"response":{"status":-1,"content":{"text":"x","encoding":"base64"}}}]}}`,
		`{"info":{"schema":"https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},"variable":[{"key":"u","value":"{{u}}"}],"item":[{"item":[{"request":{"method":"POST","url":{"raw":"{{u}}/a/:id","variable":[{"key":"id"}]},"auth":{"type":"basic"},"body":{"mode":"formdata","formdata":[{"key":"a","type":"file","src":["x"]}]}}}]},{"request":"http://h/s"}]}`,
		`{"openapi":"3.0.0","info":{"title":"t","version":"1"},"servers":[{"url":"http://h/{v}","variables":{"v":{"default":"1","enum":["1","2"]}}}],"paths":{"/a/{id}":{"parameters":[{"name":"id","in":"path","required":true,"schema":{"type":"integer","minimum":9223372036854775807}}],"post":{"requestBody":{"content":{"application/json":{"schema":{"$ref":"#/components/schemas/N"}}}},"responses":{"200":{"description":"x"}}}}},"components":{"schemas":{"N":{"type":"object","properties":{"n":{"$ref":"#/components/schemas/N"},"s":{"type":"string","minLength":99999999999,"pattern":"^a{3}$"},"l":{"type":"array","minItems":1000000,"items":{"type":"number","multipleOf":0}}}}}}}`,
		"swagger: \"2.0\"\ninfo: {title: t, version: '1'}\nhost: h\npaths:\n  /a:\n    get:\n      parameters:\n      - {name: q, in: query, type: array, items: {type: string, enum: [a]}}\n      responses: {200: {description: x}}\n",
		`<definitions xmlns="http://schemas.xmlsoap.org/wsdl/" xmlns:s="http://schemas.xmlsoap.org/wsdl/soap/" xmlns:x="http://www.w3.org/2001/XMLSchema" targetNamespace="t"><types><x:schema><x:element name="a"><x:complexType><x:sequence><x:element ref="a" minOccurs="999999"/></x:sequence></x:complexType></x:element></x:schema></types><message name="m"><part name="p" element="a"/></message><portType name="t"><operation name="o"><input message="m"/></operation></portType><binding name="b" type="t"><s:binding style="document"/><operation name="o"><s:operation soapAction="x"/></operation></binding><service name="s"><port name="p" binding="b"><s:address location="http://h/s"/></port></service></definitions>`,
		`{"template-id":"x","matched-at":"http://h/","request":"GET / HTTP/1.1\r\nHost: h\r\n\r\n","response":"HTTP/1.1 200 OK\r\n\r\n"}`,
		`{"target":{"scope":{"advanced_mode":true,"include":[{"enabled":true,"host":"^(a|b)\\.h$","port":"^443$","protocol":"https","file":"^/a.*"}],"exclude":[]}}}`,
		`{"url":"http://h/a","status":200,"raw_request":"R0VU","raw_response":"!"}`,
	} {
		f.Add([]byte(s))
	}
	path := filepath.Join(f.TempDir(), "input")
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<16 {
			return
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		for _, e := range formatRegistry {
			records, _ := ParseFileRecords(path, e.canonical, fuzzRecordCap, SpecOptions{})
			for _, rr := range records {
				if rr == nil || rr.Request() == nil {
					t.Fatalf("%s: emitted a record without a request", e.canonical)
				}
				_ = rr.Target()
			}
		}
		_, _ = DetectFormat(path)
		_, _, _ = HostCensus(path, "")
	})
}
