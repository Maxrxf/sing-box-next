package main

import "path/filepath"

// paths configDir 下全部固定路径表：相对字面量只在此出现，调用方用方法名。
// app 内嵌 paths，configDir 为唯一根，a.configFile() 等经提升直接调用；
// 动态相对路径（循环变量、暂存清单）走 join，不在表内另造名字。
type paths struct{ configDir string }

func (p paths) join(rel string) string { return filepath.Join(p.configDir, rel) }

func (p paths) confDir() string                  { return p.join("conf") }
func (p paths) subDir() string                   { return p.join("sub") }
func (p paths) certDir() string                  { return p.join("cert") }
func (p paths) logDir() string                   { return p.join("log") }
func (p paths) configFile() string               { return p.join("conf/config.json") }
func (p paths) lastArgsFile() string             { return p.join("conf/last-args.conf") }
func (p paths) clientTemplateCacheFile() string  { return p.join("conf/client-template.json") }
func (p paths) clientTemplateSourceFile() string { return p.join(".client-template-source") }
func (p paths) subTxtFile() string               { return p.join("sub/subscription.txt") }
func (p paths) subB64File() string               { return p.join("sub/subscription.b64") }
func (p paths) subInfoFile() string              { return p.join("sub/subscription-info.txt") }
func (p paths) clientConfigFile() string         { return p.join("sub/sing-box.json") }
func (p paths) certFile() string                 { return p.join("cert/cert.pem") }
func (p paths) keyFile() string                  { return p.join("cert/key.pem") }
func (p paths) cert200File() string              { return p.join("cert/cert_200.pem") }
func (p paths) certPendingFile() string          { return p.join(".cert-pending") }
func (p paths) logGlob() string                  { return p.join("log/*.log") }
func (p paths) singBoxLogFile() string           { return p.join("log/sing-box.log") }
func (p paths) argoLogFile() string              { return p.join("log/argo.log") }
func (p paths) argoWSLogFile() string            { return p.join("log/argo-ws.log") }
func (p paths) agentLogFile() string             { return p.join("log/agent.log") }
func (p paths) agentUpdateLockFile() string      { return p.join(".agent-update.lock") }
func (p paths) cloudflaredBin() string           { return p.join("cloudflared") }
func (p paths) agentFile() string                { return p.join("sb-agent") }
func (p paths) subscribeTokenFile() string       { return p.join(".subscribe-token") }
func (p paths) statsSecretFile() string          { return p.join(".stats-secret") }
func (p paths) statsStateFile() string           { return p.join(".stats-state.json") }
func (p paths) argoDomainFile() string           { return p.join(".argo-domain") }
func (p paths) argoTokenFile() string            { return p.join(".argo-token") }
func (p paths) argoTempDomainFile() string       { return p.join(".argo-temp-domain") }
func (p paths) argoSubTempDomainFile() string    { return p.join(".argo-subscribe-temp-domain") }
func (p paths) tunnelJSONFile() string           { return p.join("tunnel.json") }
func (p paths) tunnelYMLFile() string            { return p.join("tunnel.yml") }
func (p paths) installStateFile() string         { return p.join(".install-state") }
func (p paths) warpFile() string                 { return p.join(".warp.json") }
func (p paths) hoppingStateFile() string         { return p.join("hy2-hopping.state") }
func (p paths) stateLockFile() string            { return p.join(stateLockName) }
func (p paths) runScriptFile(name string) string { return p.join("run-" + name + ".sh") }
func (p paths) manualPidFile(name string) string { return p.join(name + ".pid") }
