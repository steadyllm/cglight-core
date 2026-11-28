package config

import (
	context "context"
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"time"

	"github.com/hiddify/hiddify-core/v2/cgsecure"
	"github.com/sagernet/sing-box/option"
)

func SaveCurrentConfig(ctx context.Context, path string, options option.Options) error {
	json, err := options.MarshalJSONContext(ctx)
	if err != nil {
		return err
	}
	p, err := filepath.Abs(path)
	os.MkdirAll(filepath.Dir(p), 0o755)
	fmt.Printf("Saving config to %v %+v\n", p, err)
	if err != nil {
		return err
	}
	sealed, err := cgsecure.Seal([]byte(json)) // cglight C3
	if err != nil {
		return err
	}
	return os.WriteFile(p, sealed, 0o600)
}

func DeferPanicToError(name string, err func(error)) {
	if r := recover(); r != nil {
		s := fmt.Errorf("%s panic: %s\n%s", name, r, string(debug.Stack()))
		err(s)
		<-time.After(5 * time.Second)
	}
}
