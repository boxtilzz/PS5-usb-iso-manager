/* PS5 USB ISO Manager - embedded home-screen tile assets
 * Copyright (C) 2026
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * incbin paths are relative to the repository root (the compile
 * working directory), exactly as the standalone installer's previous
 * INCASSET paths were: both Makefile and tools/package.sh compile
 * from the root.  Symbols are declared in tile_install.h.
 */
	.section .rodata
	.global xmb_param_json
	.global xmb_param_json_end
	.global xmb_param_json_size
	.align 16
xmb_param_json:
	.incbin "tools/xmb-installer/param.json"
xmb_param_json_end:
xmb_param_json_size:
	.quad xmb_param_json_end - xmb_param_json

	.global xmb_icon0_png
	.global xmb_icon0_png_end
	.global xmb_icon0_png_size
	.align 16
xmb_icon0_png:
	.incbin "sce_sys/icon0.png"
xmb_icon0_png_end:
xmb_icon0_png_size:
	.quad xmb_icon0_png_end - xmb_icon0_png

	.global xmb_websrv_html
	.global xmb_websrv_html_end
	.global xmb_websrv_html_size
	.align 16
xmb_websrv_html:
	.incbin "tools/xmb-installer/websrv.html"
xmb_websrv_html_end:
xmb_websrv_html_size:
	.quad xmb_websrv_html_end - xmb_websrv_html

/* Exact v0.2.2 launcher page bytes, kept only so a tile directory
 * written by the v0.2.2 installer can be recognised and upgraded
 * (see tile_install.c); never written as-is. */
	.global xmb_websrv_html_v0_2_2
	.global xmb_websrv_html_v0_2_2_end
	.global xmb_websrv_html_v0_2_2_size
	.align 16
xmb_websrv_html_v0_2_2:
	.incbin "tools/xmb-installer/websrv-legacy-v0.2.2.html"
xmb_websrv_html_v0_2_2_end:
xmb_websrv_html_v0_2_2_size:
	.quad xmb_websrv_html_v0_2_2_end - xmb_websrv_html_v0_2_2

	.section .note.GNU-stack,"",@progbits
