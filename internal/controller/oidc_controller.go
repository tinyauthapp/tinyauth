package controller

import (
	"github.com/gin-gonic/gin"
	"go.uber.org/dig"

	"github.com/tinyauthapp/tinyauth/internal/service"
)

type OIDCController struct{}

type OIDCControllerInput struct {
	dig.In

	OIDCService *service.OIDCService
	RouterGroup *gin.RouterGroup `name:"apiRouterGroup"`
	MainRouter  *gin.RouterGroup `name:"mainRouterGroup"`
}

func NewOIDCController(i OIDCControllerInput) *OIDCController {
	controller := &OIDCController{}
	if i.OIDCService != nil {
		i.OIDCService.Routes(i.MainRouter, i.RouterGroup)
	}
	return controller
}
