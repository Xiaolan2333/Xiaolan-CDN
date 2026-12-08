package node

import (
	"regexp"
	"sync"
)

// regexCache 缓存已编译的正则表达式。
// 规则、条件与分路径回源的表达式来自配置快照，数量有限，
// 但请求热路径上对同一表达式会重复编译，缓存后可显著降低 CPU 开销。
var regexCache sync.Map // pattern string -> *regexp.Regexp

// compileCached 返回编译后的正则，相同表达式只编译一次。
func compileCached(pattern string) (*regexp.Regexp, error) {
	if v, ok := regexCache.Load(pattern); ok {
		return v.(*regexp.Regexp), nil
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil, err
	}
	regexCache.Store(pattern, re)
	return re, nil
}
