package system

import (
	"context"
	"os"
	"strings"

	"github.com/HalxDocs/pkgV/internal/model"
)

func (st *state) scanSSH(ctx context.Context) error {
	_ = ctx
	st.scanFile(homeJoin(st.home, ".ssh", "authorized_keys"), st.analyzeAuthorizedKeys)
	st.scanFile(homeJoin(st.home, ".ssh", "config"), st.analyzeSSHConfig)
	return nil
}

