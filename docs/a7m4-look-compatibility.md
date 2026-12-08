# A7M4 公开 JSON 的字节兼容性

来源：[α7 IV 滤镜库](https://erlla.github.io/sony-a7m4-custom-firmware/)。2026-11-28 检查页面当时列出的 32 个机身 JSON。输入内容未经重存；本表用 SHA-256 标识实际输入，不借用其他版本的训练成绩。

对每个文件运行本项目照片方案编译器，并用 A7M4 工程的 training/source/look_v2.py 独立编译。32/32 个文件的内容标识、照片参数（4,644 字节）、取景参数（1,196 字节）、照片和取景的 405 点网格均完全相同。这只验证 JSON 和内部数据布局，不证明 A9M3 的 JPEG 或取景效果与 A7M4 一致。

复查：将原 JSON 放入同一目录，运行 python tests/check_a7m4_look_files.py <目录>；可用 --report <输出路径> 保存每个输入的摘要。

| 方案 / 原文件 | 字节 | SHA-256 |
| --- | ---: | --- |
| [ACROS](https://erlla.github.io/sony-a7m4-custom-firmware/filters/fuji/acros.json) | 24873 | ffd83376abc31fcbe1d67241064db69af0f36e631ea81e4b0dd3ea6c5eda3dff |
| [ASTIA](https://erlla.github.io/sony-a7m4-custom-firmware/filters/fuji/astia.json) | 24306 | b75e4a039df96d7606a5e230b91be889399b9dd5f36cbcbb2cff550765a0f6cf |
| [CLASSIC CHROME](https://erlla.github.io/sony-a7m4-custom-firmware/filters/fuji/cc.json) | 24824 | ac9ac4237e1605027885e1ee9f44948fdadc065ebc310dc8b3f7ec131fbcb8c6 |
| [CLASSIC Neg.](https://erlla.github.io/sony-a7m4-custom-firmware/filters/fuji/classic-neg.json) | 24140 | c080c7f90e3fb36e4926c68efe61bd82fa78ba9a045744c69620e1946f3f5214 |
| [ETERNA BLEACH BYPASS](https://erlla.github.io/sony-a7m4-custom-firmware/filters/fuji/eterna-bleach-bypass.json) | 23843 | 8ee257d61ed230dd2fdc2716d14388af38de4ad69c1d23e5c2f2401191b0aa1e |
| [ETERNA](https://erlla.github.io/sony-a7m4-custom-firmware/filters/fuji/eterna.json) | 24230 | 213897384a21e2daf76a56b7dc503f3feddc1e1c130abb2797503160cbc77bee |
| [NOSTALGIC Neg.](https://erlla.github.io/sony-a7m4-custom-firmware/filters/fuji/nostalgic-neg.json) | 24500 | 7a102bb9673282e2eba2386a079eac442315decc13f041616b351f3ece9ea222 |
| [PRO Neg. Hi](https://erlla.github.io/sony-a7m4-custom-firmware/filters/fuji/pro-neg-hi.json) | 24262 | 7d0c774aa863b96825d29bf206c17989e34efb35dcff9f0bce345e7dfb222131 |
| [PRO Neg. Std](https://erlla.github.io/sony-a7m4-custom-firmware/filters/fuji/pro-neg-std.json) | 24222 | 68b8d0507eaddd575cefec0b03b60e1a088a873aa18f1ede42609b3ec9907d6e |
| [PROVIA](https://erlla.github.io/sony-a7m4-custom-firmware/filters/fuji/provia.json) | 24242 | 45fe17cbd74c88d0f5359a1f098b6259a3ac672f916fac511a30794ac57845b5 |
| [REALA ACE](https://erlla.github.io/sony-a7m4-custom-firmware/filters/fuji/reala-ace.json) | 24541 | 3b40efd4b058f39bd1d7305cf95cdddf23d9646517307984986857c9db0561af |
| [Velvia](https://erlla.github.io/sony-a7m4-custom-firmware/filters/fuji/velvia.json) | 24329 | 1622a5110557acfd83de60d9069f23c1b412e4173491622af7ab7be56b272baa |
| [Gold 200 B](https://erlla.github.io/sony-a7m4-custom-firmware/filters/kodak/gold-200-b.json) | 24466 | 50a03c019fb8cfc32e6b58266b2259d9e407ca97b85c5f0bc84d2653653d5a53 |
| [Gold 200 NB](https://erlla.github.io/sony-a7m4-custom-firmware/filters/kodak/gold-200-nb.json) | 24469 | 1ef5607bfa60272f10e9af7c9354f21ccd48807dce8c4088adf7fbe0607dd9c3 |
| [Portra 160 B](https://erlla.github.io/sony-a7m4-custom-firmware/filters/kodak/portra-160-b.json) | 24399 | 216488ab95ce63d8fd1bcc31c921ade1f199ec514fdbc668aa084ded1eeefc17 |
| [Portra 160 NB](https://erlla.github.io/sony-a7m4-custom-firmware/filters/kodak/portra-160-nb.json) | 24561 | f59fe8810f58a955eee28d834333c393bcd7071ed6404d98fb9d15de06eecf8a |
| [Portra 800 B](https://erlla.github.io/sony-a7m4-custom-firmware/filters/kodak/portra-800-b.json) | 24483 | 5dda3de602d709dece240f81cff48561208fb99727a4a3413ed4ff92b9dd03ee |
| [Portra 800 NB](https://erlla.github.io/sony-a7m4-custom-firmware/filters/kodak/portra-800-nb.json) | 24679 | e1c947f4450f5bc500a323b171209893af3b191d1041db5f38efb1487381f5fc |
| [Portra 400 B](https://erlla.github.io/sony-a7m4-custom-firmware/filters/kodak/portra400-b.json) | 24376 | a246cbf2b94da4956bba0ad414971f0e00bea86e68172b77fe9b2c462ecd1410 |
| [Portra 400 NB](https://erlla.github.io/sony-a7m4-custom-firmware/filters/kodak/portra400-nb.json) | 24332 | 5c513170058ed64c010b535de51fbdb052f75e440da90e0ffdfa7ce29e9825aa |
| [Leica M10R Standard](https://erlla.github.io/sony-a7m4-custom-firmware/filters/leica/leica-m10r-standard.json) | 24442 | 2ed435930aa4c6291e3a928985ad1e96a178b502e11941039e9b02b174085ee8 |
| [Leica M9 Embedded](https://erlla.github.io/sony-a7m4-custom-firmware/filters/leica/leica-m9-embedded.json) | 24480 | c155ed6da0d28a7f19140c8e74a37ac0c77376165290d51e51c25962fb6020ae |
| [Leica M9 Standard](https://erlla.github.io/sony-a7m4-custom-firmware/filters/leica/leica-m9-standard.json) | 24393 | a017b46c30d2cbafe4090a1aa9240544d9d0c5cb23bb4d496e3cee772d8321fb |
| [Ricoh Bleach Bypass Cold](https://erlla.github.io/sony-a7m4-custom-firmware/filters/ricoh/ricoh-bleach-bypass-cold.json) | 23624 | a4c39749c78ad95ecb99ef7efbfc001110804e9ac25cd164838c0f007b4eeb8d |
| [Ricoh Bleach Bypass Warm](https://erlla.github.io/sony-a7m4-custom-firmware/filters/ricoh/ricoh-bleach-bypass-warm.json) | 23599 | 5e3f7160b8602c7aad3da63e9ec6f4bb57012ba587c662393a60bbec1e7607e0 |
| [Ricoh Bleach Bypass](https://erlla.github.io/sony-a7m4-custom-firmware/filters/ricoh/ricoh-bleach-bypass.json) | 23675 | 7dda84ff706e1e2200cc661bdfd3abec9f0d676861648685898b94d545123e31 |
| [Ricoh Cinema Green](https://erlla.github.io/sony-a7m4-custom-firmware/filters/ricoh/ricoh-cinema-green.json) | 24253 | 5f996db3529e8317c5ca9c22cd30b223900f6998bf0e6fb557eff8ff2b399a25 |
| [Ricoh Cinema Yellow](https://erlla.github.io/sony-a7m4-custom-firmware/filters/ricoh/ricoh-cinema-yellow.json) | 24237 | 5f6aa82035877c798792828ec1fac9b234561bdc1450a220a13f0964294e2ef8 |
| [Ricoh Hard Monotone](https://erlla.github.io/sony-a7m4-custom-firmware/filters/ricoh/ricoh-hard-monotone.json) | 23244 | 9e965395e434d40f830e590fe17e8782d0be4ec3941da83e6a6960391157a6cc |
| [理光负片](https://erlla.github.io/sony-a7m4-custom-firmware/filters/ricoh/ricoh-negative.json) | 24270 | 9f24014c11fe50d19fc06840fe709c3a6248d2c3a716966f661589c5a06918bf |
| [理光正片](https://erlla.github.io/sony-a7m4-custom-firmware/filters/ricoh/ricoh-positive.json) | 24233 | d24829af53d8462843b73835364b36b2f5ef298d4c6a295ae8173cdf9cb1829a |
| [Ricoh Vivid](https://erlla.github.io/sony-a7m4-custom-firmware/filters/ricoh/ricoh-vivid.json) | 24420 | 8844521a20aa96aa54f5500a4f99843a18963043aeec5053d78088664522ed7c |
