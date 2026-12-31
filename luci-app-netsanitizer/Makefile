include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-netsanitizer
PKG_VERSION:=1.0.1
PKG_RELEASE:=1

LUCI_TITLE:=LuCI app for NetSanitizer
LUCI_DESCRIPTION:=Configure NetSanitizer decryption policy, rules, CA certificate and diagnostics.
LUCI_DEPENDS:=+luci-base +netsanitizer
LUCI_PKGARCH:=all

define Package/luci-app-netsanitizer/install
	$(INSTALL_DIR) $(1)/usr/libexec/rpcd
	$(INSTALL_BIN) ./root/usr/libexec/rpcd/netsanitizer $(1)/usr/libexec/rpcd/netsanitizer

	$(INSTALL_DIR) $(1)/usr/share/rpcd/acl.d
	$(INSTALL_DATA) ./root/usr/share/rpcd/acl.d/luci-app-netsanitizer.json $(1)/usr/share/rpcd/acl.d/luci-app-netsanitizer.json

	$(INSTALL_DIR) $(1)/usr/share/luci/menu.d
	$(INSTALL_DATA) ./root/usr/share/luci/menu.d/luci-app-netsanitizer.json $(1)/usr/share/luci/menu.d/luci-app-netsanitizer.json

	$(INSTALL_DIR) $(1)/www/luci-static/resources/view/netsanitizer
	$(INSTALL_DATA) ./htdocs/luci-static/resources/view/netsanitizer/*.js $(1)/www/luci-static/resources/view/netsanitizer/
	$(INSTALL_DATA) ./htdocs/luci-static/resources/view/netsanitizer/*.css $(1)/www/luci-static/resources/view/netsanitizer/

	$(INSTALL_DIR) $(1)/www/luci-static/resources/netsanitizer
	$(INSTALL_DATA) ./htdocs/luci-static/resources/netsanitizer/*.svg $(1)/www/luci-static/resources/netsanitizer/
	$(INSTALL_DATA) ./htdocs/luci-static/resources/netsanitizer/*.css $(1)/www/luci-static/resources/netsanitizer/

	$(INSTALL_DIR) $(1)/usr/share/netsanitizer
	$(INSTALL_DATA) ./root/usr/share/netsanitizer/ip2region_v4.xdb $(1)/usr/share/netsanitizer/ip2region_v4.xdb
	$(INSTALL_DATA) ./root/usr/share/netsanitizer/ip2region.LICENSE.md $(1)/usr/share/netsanitizer/ip2region.LICENSE.md

	$(INSTALL_DIR) $(1)/etc/uci-defaults
	$(INSTALL_BIN) ./root/etc/uci-defaults/99-netsanitizer $(1)/etc/uci-defaults/99-netsanitizer
endef

define Package/luci-app-netsanitizer/postrm
#!/bin/sh
if [ "$${1}" = "remove" ] || [ "$${1}" = "purge" ]; then
	rm -f /usr/libexec/rpcd/netsanitizer
	rm -f /usr/share/rpcd/acl.d/luci-app-netsanitizer.json
	rm -f /usr/share/luci/menu.d/luci-app-netsanitizer.json
	rm -rf /www/luci-static/resources/view/netsanitizer
	rm -f /www/luci-static/resources/netsanitizer/logo.svg
	rm -f /tmp/luci-indexcache*
	rm -rf /tmp/luci-modulecache/
fi
exit 0
endef

include $(TOPDIR)/feeds/luci/luci.mk
