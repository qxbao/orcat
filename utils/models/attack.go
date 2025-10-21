package models

import "github.com/qxbao/orcat/utils"


type AttackInterface interface {
	Start() error
}

type Attack struct {
	AttackInterface
	Name    string
	Version string
	Config  utils.Config
}