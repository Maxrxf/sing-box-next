package main

// 证书：自签 cert.pem/cert_200.pem 生成、配对校验、pin 指纹。

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

// ---------- 证书 ----------
func certMatchesSNI(c *x509.Certificate, sni string) bool {
	if c == nil {
		return false
	}
	if c.Subject.CommonName == sni {
		return true
	}
	for _, d := range c.DNSNames {
		if d == sni {
			return true
		}
	}
	return false
}

// certFatal 证书生成/配对失败即中止（签名保持兼容，沿用本代码库
// errf+fixf+Exit(1) 机制，不让坏证书流进配置生成）。
func (a *app) certFatal(what string, err error) {
	a.errf("%s：%v", what, err)
	a.fixf("确认 openssl 已安装且 %s/cert 可写（sb -d 或重跑 install 会装依赖），删掉 %s/cert 下残缺的 cert.pem/key.pem/cert_200.pem 后重跑 generate-config", a.configDir, a.configDir)
	os.Exit(1)
}

var sniSafeRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]*$`)

func (a *app) certSNI() string {
	sni := strOr(a.sni, defaultSNI)
	if !sniSafeRe.MatchString(sni) {
		a.certFatal("SNI 含非法字符，拒绝拼进 openssl 参数", fmt.Errorf("%q", sni))
	}
	return sni
}

// runOpenssl 跑 openssl 并把失败输出带回（不吞错）。
func runOpenssl(args ...string) error {
	out, err := exec.Command("openssl", args...).CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if len(msg) > 300 {
			msg = msg[:300]
		}
		return fmt.Errorf("openssl %s 失败：%v %s", strings.Join(args[:1], " "), err, msg)
	}
	return nil
}

func (a *app) ensureCert() (string, string) {
	cert := filepath.Join(a.configDir, "cert/cert.pem")
	key := filepath.Join(a.configDir, "cert/key.pem")
	sni := a.certSNI()
	c := parseCertFile(cert)
	need := c == nil || time.Now().After(c.NotAfter) ||
		time.Now().Add(5*time.Minute).Before(c.NotBefore) || !certMatchesSNI(c, sni)
	if !need {
		if _, err := tls.LoadX509KeyPair(cert, key); err != nil {
			need = true // key 缺失或与 cert 不配对
		}
	}
	if need {
		a.ensureDirs()
		// 先生成到随机 tmp、验配对+SNI 后再 rename，失败不 clobber 旧证书
		tmpCert, tmpKey := atomicTmpPath(cert), atomicTmpPath(key)
		defer os.Remove(tmpCert)
		defer os.Remove(tmpKey)
		// 预建 O_EXCL 占位：openssl -out/-keyout 只截断已有普通
		// 文件，不跟随预置 symlink 写到别处。
		if err := precreateTmpFile(tmpCert); err != nil {
			a.certFatal("创建证书临时文件失败", err)
		}
		if err := precreateTmpFile(tmpKey); err != nil {
			a.certFatal("创建私钥临时文件失败", err)
		}
		if err := runOpenssl("req", "-x509", "-newkey", "rsa:2048", "-keyout", tmpKey, "-out", tmpCert,
			"-days", "3650", "-nodes", "-subj", "/CN="+sni); err != nil {
			a.certFatal("生成自签证书失败", err)
		}
		os.Chmod(tmpKey, 0o600)
		os.Chmod(tmpCert, 0o644)
		if _, err := tls.LoadX509KeyPair(tmpCert, tmpKey); err != nil {
			a.certFatal("新生成的证书与私钥不配对，已中止（旧证书未动）", err)
		}
		if nc := parseCertFile(tmpCert); nc == nil || !certMatchesSNI(nc, sni) || time.Now().After(nc.NotAfter) {
			a.certFatal("新生成的证书校验不通过（SNI/有效期），已中止（旧证书未动）", fmt.Errorf("CN/SAN 与 %s 不符或已过期", sni))
		}
		if err := os.Rename(tmpKey, key); err != nil {
			a.certFatal("证书私钥落盘失败", err)
		}
		if err := os.Rename(tmpCert, cert); err != nil {
			a.certFatal("证书落盘失败", err)
		}
		syncDir(filepath.Dir(cert))
		fmt.Fprintf(a.errOut, "%s[INFO] 已生成自签证书 %s（CN=%s，客户端需 allow insecure / 跳过验证）%s\n", blue, cert, sni, nc)
	}
	// 存量证书也做最终配对校验，不配对不放行
	if _, err := tls.LoadX509KeyPair(cert, key); err != nil {
		a.certFatal("证书与私钥不配对或缺失，已中止生成", err)
	}
	return cert, key
}

// precreateTmpFile O_EXCL 预建随机 tmp 占位（600），供 openssl
// 等外部工具截断写入，避免跟随预置 symlink。
func precreateTmpFile(path string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	return f.Close()
}

// cert200Reusable cert_200 能否原样复用（生成流程与守护临期重签
// 共用同一判据）：与 key 配对、CN 与唯一 SAN 都是 sni（守护重签
// 取 SAN[0]，多 SAN/错 SAN 会把域名签错）、已生效且剩余 >7 天、
// 总有效期不超过 200 天（naive 客户端上限，超长证书会被拒）。
func cert200Reusable(certPath, keyPath, sni string) bool {
	c := parseCertFile(certPath)
	if c == nil || c.Subject.CommonName != sni {
		return false
	}
	if len(c.DNSNames) != 1 || c.DNSNames[0] != sni {
		return false
	}
	now := time.Now()
	if now.Add(5*time.Minute).Before(c.NotBefore) || time.Until(c.NotAfter) < 7*24*time.Hour {
		return false
	}
	if c.NotAfter.Sub(c.NotBefore) > 200*24*time.Hour+time.Hour {
		return false
	}
	_, err := tls.LoadX509KeyPair(certPath, keyPath)
	return err == nil
}

func (a *app) ensureCert200() string {
	cert200 := filepath.Join(a.configDir, "cert/cert_200.pem")
	key := filepath.Join(a.configDir, "cert/key.pem")
	sni := a.certSNI()
	if !cert200Reusable(cert200, key, sni) {
		a.ensureDirs()
		if _, err := os.Stat(key); err != nil {
			a.certFatal("Naive 200 天证书需要已有私钥 "+key+"，但它不存在（先生成主证书）", err)
		}
		tmpCert := atomicTmpPath(cert200)
		defer os.Remove(tmpCert)
		if err := precreateTmpFile(tmpCert); err != nil {
			a.certFatal("创建 Naive 证书临时文件失败", err)
		}
		if err := runOpenssl("req", "-x509", "-new", "-key", key, "-out", tmpCert,
			"-days", "200", "-nodes", "-subj", "/CN="+sni, "-addext", "subjectAltName=DNS:"+sni); err != nil {
			a.certFatal("生成 Naive 200 天证书失败", err)
		}
		os.Chmod(tmpCert, 0o644)
		// 落盘前按守护复用判据全验（配对/SNI/有效期），不过不替换旧证
		if !cert200Reusable(tmpCert, key, sni) {
			a.certFatal("新生成的 Naive 证书校验不通过（配对/SNI/有效期），已中止（旧证书未动）", fmt.Errorf("cert_200 与 key/SNI %s 不符或有效期异常", sni))
		}
		if err := os.Rename(tmpCert, cert200); err != nil {
			a.certFatal("Naive 证书落盘失败", err)
		}
		syncDir(filepath.Dir(cert200))
		fmt.Fprintf(a.errOut, "%s[INFO] 已生成 Naive 专用 200 天自签证书 %s（SAN=%s，临期守护自动重签）%s\n", blue, cert200, sni, nc)
	}
	os.Chmod(key, 0o600)
	// 最终保证：留下的证书守护可直接复用/临期重签
	if !cert200Reusable(cert200, key, sni) {
		a.certFatal("Naive 证书与私钥不配对或 SNI/有效期不符，已中止生成", fmt.Errorf("cert_200 不可复用（SNI %s）", sni))
	}
	return cert200
}
func parseCertFile(path string) *x509.Certificate {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil
	}
	return c
}
func certPins(certPath string) (string, string) {
	c := parseCertFile(certPath)
	if c == nil {
		return "", ""
	}
	spki := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	leaf := sha256.Sum256(c.Raw)
	return base64.StdEncoding.EncodeToString(spki[:]), hex.EncodeToString(leaf[:])
}
