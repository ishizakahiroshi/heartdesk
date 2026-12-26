package config

import (
	"reflect"
	"strings"
	"testing"
)

// app は設定を JSON に通して写す（写しを渡して、元を書き換えられないようにする）。JSON に出ない項目が
// あると、設定ファイルには書いてあるのに、動いている間だけ空になる。
func TestEveryConfigFieldSurvivesTheCopy(t *testing.T) {
	seen := map[reflect.Type]bool{}
	var walk func(reflect.Type, string)
	walk = func(typ reflect.Type, at string) {
		switch typ.Kind() {
		case reflect.Pointer, reflect.Slice, reflect.Array, reflect.Map:
			walk(typ.Elem(), at)
			return
		case reflect.Struct:
		default:
			return
		}
		if seen[typ] || !strings.HasPrefix(typ.PkgPath()+"/", "github.com/ishizakahiroshi/heartdesk/") && typ.Name() != "" {
			return
		}
		seen[typ] = true
		for i := range typ.NumField() {
			f := typ.Field(i)
			if !f.IsExported() || f.Tag.Get("toml") == "-" {
				continue
			}
			if f.Tag.Get("json") == "-" {
				t.Errorf("%s.%s is read from the files but lost in the copy", at, f.Name)
			}
			walk(f.Type, at+"."+f.Name)
		}
	}
	walk(reflect.TypeFor[AppConfig](), "AppConfig")
	if len(seen) < 5 {
		t.Fatalf("only %d types were checked", len(seen))
	}
}
