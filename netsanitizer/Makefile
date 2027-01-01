include $(TOPDIR)/rules.mk

PKG_NAME:=netsanitizer
PKG_VERSION:=1.0.1
PKG_RELEASE:=231

PKG_LICENSE:=MIT
PKG_MAINTAINER:=netsanitizer

include $(INCLUDE_DIR)/package.mk
include $(TOPDIR)/feeds/packages/lang/golang/golang-package.mk

GO_PKG:=github.com/netsanitizer/netsanitizer
GO_PKG_BUILD_PKG:=./cmd/netsanitizerd ./cmd/netsanitizer-flow ./cmd/netsanitizer-dfi ./cmd/media-tap
GO_PKG_LDFLAGS:=-s -w -X main.buildVersion=$(PKG_VERSION)-$(PKG_RELEASE) -X main.buildCommit=$(shell git -C ./src rev-parse --short HEAD 2>/dev/null || echo unknown) -X main.buildTime=$(shell date -u +%Y-%m-%dT%H:%M:%SZ)

define Package/netsanitizer
  SECTION:=net
  CATEGORY:=Network
  TITLE:=NetSanitizer - router-level network sanitizer (ad filtering + security)
  URL:=https://github.com/lff2009/NetSanitizer
  DEPENDS:=$(GO_ARCH_DEPENDS) +nftables-json +ip-full +kmod-nft-tproxy +ca-bundle +openssl-util +zoneinfo-core
endef

define Package/netsanitizer/description
  NetSanitizer transparent MITM gateway for OpenWrt. ABP/uBO filtering, HLS/DASH ad
  removal, policy-based TLS decryption, DFI/media/IPS/YARA security engines and LuCI
  management. Historical package/binary identifiers keep the "netsanitizer" prefix.
endef

define Package/netsanitizer/conffiles
/etc/config/netsanitizer
/etc/netsanitizer/passthrough.list
/etc/netsanitizer/decrypt.list
/etc/netsanitizer/go-decrypt.list
/etc/netsanitizer/sni_block.txt
endef

define Build/Prepare
	$(call Build/Prepare/Default)
	$(CP) ./src/. $(PKG_BUILD_DIR)/
endef

define Package/netsanitizer/install
	$(call GoPackage/Package/Install/Bin,$(PKG_INSTALL_DIR))
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) $(PKG_INSTALL_DIR)/usr/bin/netsanitizerd $(1)/usr/bin/netsanitizerd-full
	ln -sf /usr/bin/netsanitizerd-full $(1)/usr/bin/netsanitizerd
	$(INSTALL_BIN) $(PKG_INSTALL_DIR)/usr/bin/netsanitizer-flow $(1)/usr/bin/netsanitizer-flow
	$(INSTALL_BIN) $(PKG_INSTALL_DIR)/usr/bin/netsanitizer-dfi $(1)/usr/bin/netsanitizer-dfi
	$(INSTALL_BIN) $(PKG_INSTALL_DIR)/usr/bin/media-tap $(1)/usr/bin/netsanitizer-media-tap
ifeq ($(ARCH),x86_64)
	$(INSTALL_BIN) ./files/usr/bin/netsanitizer-engine $(1)/usr/bin/netsanitizer-engine
	$(INSTALL_BIN) ./files/usr/bin/netsanitizer-ips $(1)/usr/bin/netsanitizer-ips
	$(INSTALL_BIN) ./files/usr/bin/netsanitizer-yara $(1)/usr/bin/netsanitizer-yara
endif

	$(INSTALL_DIR) $(1)/usr/sbin
	$(INSTALL_BIN) ./files/usr/sbin/netsanitizer-upgrade $(1)/usr/sbin/netsanitizer-upgrade
	$(INSTALL_BIN) ./files/usr/sbin/netsanitizer-ab-watch $(1)/usr/sbin/netsanitizer-ab-watch

	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/etc/init.d/netsanitizer $(1)/etc/init.d/netsanitizer

	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./files/etc/config/netsanitizer $(1)/etc/config/netsanitizer

	$(INSTALL_DIR) $(1)/etc/netsanitizer/certs
	$(INSTALL_DIR) $(1)/etc/netsanitizer/cache
	$(INSTALL_DIR) $(1)/etc/netsanitizer/rules.d
	$(INSTALL_DIR) $(1)/etc/netsanitizer/snapshots
	$(INSTALL_DIR) $(1)/etc/netsanitizer/yara/core
	$(INSTALL_DIR) $(1)/etc/netsanitizer/yara/user
	$(INSTALL_CONF) ./files/etc/netsanitizer/yara/core/core.yar $(1)/etc/netsanitizer/yara/core/core.yar
	$(INSTALL_CONF) ./files/etc/netsanitizer/yara/core/security.yar $(1)/etc/netsanitizer/yara/core/security.yar
	$(INSTALL_CONF) ./files/etc/netsanitizer/yara/user/README.txt $(1)/etc/netsanitizer/yara/user/README.txt
	$(INSTALL_CONF) ./files/etc/netsanitizer/passthrough.list $(1)/etc/netsanitizer/passthrough.list
	$(INSTALL_CONF) ./files/etc/netsanitizer/decrypt.list $(1)/etc/netsanitizer/decrypt.list
	$(INSTALL_CONF) ./files/etc/netsanitizer/go-decrypt.list $(1)/etc/netsanitizer/go-decrypt.list
	$(INSTALL_CONF) ./files/etc/netsanitizer/sni_block.txt $(1)/etc/netsanitizer/sni_block.txt
	$(INSTALL_CONF) ./files/etc/netsanitizer/media-fingerprints.jsonl $(1)/etc/netsanitizer/media-fingerprints.jsonl
	$(INSTALL_CONF) ./files/etc/netsanitizer/rules.d/50-doh.txt $(1)/etc/netsanitizer/rules.d/50-doh.txt
	$(INSTALL_CONF) ./files/etc/netsanitizer/rules.d/99-ad-gaps.txt $(1)/etc/netsanitizer/rules.d/99-ad-gaps.txt
	$(INSTALL_CONF) ./files/etc/netsanitizer/rules.d/99-infra-allow.txt $(1)/etc/netsanitizer/rules.d/99-infra-allow.txt
	$(INSTALL_CONF) ./files/etc/netsanitizer/rules.d/99-hongguo.txt $(1)/etc/netsanitizer/rules.d/99-hongguo.txt
	$(INSTALL_DATA) ./files/etc/netsanitizer/cn_ip.txt $(1)/etc/netsanitizer/cn_ip.txt

	$(INSTALL_DIR) $(1)/lib/upgrade/keep.d
	echo "/etc/netsanitizer/" > $(1)/lib/upgrade/keep.d/netsanitizer
endef

define Package/netsanitizer/postrm
#!/bin/sh
if [ "$${1}" = "remove" ] || [ "$${1}" = "purge" ]; then
	[ -x /etc/init.d/netsanitizer ] && /etc/init.d/netsanitizer stop >/dev/null 2>&1
	rm -f /etc/rc.d/*netsanitizer*
	rm -rf /tmp/netsanitizer* /var/run/netsanitizer* /var/log/netsanitizer*
	rm -f /www/netsanitizer-ca.crt
fi
exit 0
endef

$(eval $(call BuildPackage,netsanitizer))
