package plugin

import (
	"context"
	"github.com/gin-gonic/gin"
)

type Plugin interface {
	Name() string
	Version() string
	Description() string

	Init() error
	Start() error
	Stop() error

	RegisterRoutes(r *gin.Engine)
	RegisterHooks(h *HookManager)
}

type HookPoint string

const (
	HookAfterContainerCreate HookPoint = "after_container_create"
	HookAfterContainerDelete HookPoint = "after_container_delete"
	HookTrafficOverLimit     HookPoint = "traffic_over_limit"
)

type HookFunc func(ctx context.Context, data map[string]interface{}) error

type HookManager struct {
	hooks map[HookPoint][]HookFunc
}

func NewHookManager() *HookManager {
	return &HookManager{
		hooks: make(map[HookPoint][]HookFunc),
	}
}

func (h *HookManager) Register(point HookPoint, fn HookFunc) {
	h.hooks[point] = append(h.hooks[point], fn)
}

func (h *HookManager) TriggerAsync(point HookPoint, ctx context.Context, data map[string]interface{}) {
	for _, fn := range h.hooks[point] {
		go fn(ctx, data)
	}
}
