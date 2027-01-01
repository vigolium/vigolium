package jsext

import (
	"fmt"
	"runtime/debug"
	"strings"
	"testing"

	"github.com/grafana/sobek"
)

// hostileJSArgs are argument expressions a script may pass to any API function:
// wrong types, extreme numbers, broken strings and objects whose accessors throw.
var hostileJSArgs = []string{
	`undefined`, `null`, `true`, `-1`, `1e308`, `NaN`, `9007199254740993`,
	`""`, `"\ud800\u0000\u023a%zz"`, `"a.b.c"`, `"http://127.0.0.1:1/%zz?a=b"`, `"(?<x>[a-z]+"`,
	`"{\"a\":[1,{\"b\":null}]}"`, `"HTTP/1.1 200 OK\r\nA: b\r\n\r\n<a href=x>"`,
	`[]`, `[null,undefined,{},"a"]`, `new Array(3)`, `{}`, `{a:{b:[1]},length:-1,url:null,headers:5,body:[],status:"x"}`,
	`Object.create(null)`, `Symbol("s")`, `10n`, `function(){ throw new Error("cb") }`, `function(){ return null }`,
	`new Proxy({}, {get(){ throw new Error("get") }, ownKeys(){ return ["a"] }})`,
	`(function(){ var o = {}; o.self = o; return o })()`, `new Date(NaN)`, `new Uint8Array(2)`, `/x/g`,
	`new Map([[1,2]])`, `{toString(){ throw new Error("ts") }}`, `{toString: null, valueOf: null}`,
}

// TestJSAPISurvivesHostileArguments calls every side-effect-free API function
// with hostile arguments. A script may get an exception, never a Go panic.
func TestJSAPISurvivesHostileArguments(t *testing.T) {
	for _, def := range allFuncDefs() {
		if def.MakeHandler == nil || def.Effect != EffectPure {
			continue
		}
		callWithHostileArgs(t, def)
	}
}

func callWithHostileArgs(t *testing.T, def JSFuncDef) {
	t.Helper()
	vm := sobek.New()
	vigolium := vm.NewObject()
	_ = vm.Set("vigolium", vigolium)
	registerFuncs(vm, APIOptions{Mode: ModeLoad, ScriptID: "fuzz"}, []JSFuncDef{def})
	seen := map[string]bool{}
	call := func(args ...string) {
		src := def.FullName() + "(" + strings.Join(args, ", ") + ")"
		defer func() {
			if p := recover(); p != nil {
				if key := fmt.Sprint(p); !seen[key] {
					seen[key] = true
					t.Errorf("%s panicked: %v\n%s", src, p, debug.Stack())
				}
			}
		}()
		_, _ = vm.RunString(src)
	}
	call()
	for i, a := range hostileJSArgs {
		call(a)
		for j, b := range hostileJSArgs {
			// Short mode keeps equal pairs and a sixth of the others.
			if testing.Short() && (i-j)%6 != 0 {
				continue
			}
			call(a, b)
			call(a, b, hostileJSArgs[(i*7+j)%len(hostileJSArgs)])
		}
	}
}
