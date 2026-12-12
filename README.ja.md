<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/ForexRobotics/pqc-compass/main/docs/img/pqc-compass-logo-dark.png">
  <img src="https://raw.githubusercontent.com/ForexRobotics/pqc-compass/main/docs/img/pqc-compass-logo.png" alt="PQC Compass" align="right" width="88">
</picture>

# PQC Compass

[English](README.md)

ポスト量子暗号（PQC）への移行に向けた、暗号の棚卸しスキャナです。TLS/SSHの接続先とローカルの設定を調べ、
**量子計算機に弱い暗号**と、**PQ側が格子暗号だけに依存している箇所**を、優先度つきで一覧にします。
結果は CycloneDX 1.6 の CBOM（暗号部品表）として出力できます。

> Post-quantum crypto inventory scanner. Finds quantum-vulnerable and lattice-only cryptography on
> TLS/SSH endpoints and in local configuration, ranks it, and emits a CycloneDX 1.6 CBOM.

## 目指す方向

どれか一つの方式に賭けるのは危険です。楕円曲線と RSA は量子計算機で破られ、PQ の主役である格子暗号にも
2026年11月以降、長期の信頼に疑問が出ています。PQC Compass は **「多様に、そして差し替えられるように」** を指します。

- **鍵交換は今すぐハイブリッドに**（古典 + ML-KEM）。片方が破られても守れるように。
- **10年以上秘密にしたいものには、格子以外の方式も**（HQC、Classic McEliece、事前共有鍵）。
- **ファームウェアなど長く使う署名には、ハッシュ署名を**。
- **暗号の所在を把握し、すぐ入れ替えられる状態に**（クリプト・アジリティ）。

いま確認すべきこと：Chrome は 2027年3月15日から、CA の鍵が ECDSA P-256 の証明書チェーンをブロックします。
`pqc-compass scan` で検出できます。有効期限が切れた証明書や、まもなく切れる証明書（有効期間の残り3分の1、最長30日）も知らせます。

## レベル

| レベル | 意味 | 例 |
| --- | --- | --- |
| L0 | 古典暗号としても弱い | TLS 1.0/1.1、RSA-1024、`diffie-hellman-group1-sha1`、`ssh-rsa` |
| L1 | 古典暗号のみ（量子計算機で解読可能） | `x25519` 単独、ECDSA/RSA証明書、`curve25519-sha256` |
| L2 | PQ対応だが、PQ側は格子のみ | `X25519MLKEM768`、`mlkem768x25519-sha256`、ML-DSA |
| L3 | 格子以外のPQを含む | LMS/XMSS/SLH-DSA、HQC・Classic McEliece との組み合わせ |

判定は `src/pqc_compass/rules/default.yaml` で行います。標準の改訂や新しい暗号解析の結果には、
コードを変えずにルールの更新だけで追従できます。`--rules` で独自のルールも使えます。

## 使い方

```sh
pipx install pqc-compass   # または pip install pqc-compass

# ネットワーク走査（TLSとSSH。ポート22は自動でSSHとして扱う）
pqc-compass scan example.com mail.example.com:465 ssh://10.0.0.5:22
pqc-compass scan -T targets.txt -f cbom -o cbom.json

# メール：25/587/143/110 は STARTTLS、465/993/995 は最初からTLS（ポート番号で自動判定）
pqc-compass scan smtp://mx.example.com imap://mail.example.com mail.example.com:995

# データベース：PostgreSQL（SSLRequest、5432）、MySQL/MariaDB（SSL要求、3306）、Redis/ValkeyのTLS
pqc-compass scan postgres://db.example.com mysql://db.example.com:3306 rediss://cache.example.com:6379

# MQTT over TLS（8883）
pqc-compass scan mqtts://broker.example.com

# OPC UA（4840）：GetEndpoints だけ（セッションは作らない）で、エンドポイントごとの
# セキュリティポリシーとモード、サーバー証明書を見る
pqc-compass scan opc.tcp://plc.example.com:4840

# このホストの設定（sshd / nginx / Apache / HAProxy / Caddy / Traefik / Postfix / Dovecot / PostgreSQL / MySQL / MariaDB /
# Redis / Valkey / Mosquitto / OpenVPN / strongSwan / WireGuard / OpenSSL）と、OpenSSL・OpenSSHのバージョン
pqc-compass local
pqc-compass local --root /mnt/image   # マウントしたディスクイメージやコンテナのルートを調べる

# 証明書ファイル：PEM/DERに加えて、Javaのキーストア（JKS、JCEKS）とPKCS#12（.p12/.pfx）
pqc-compass files /etc/letsencrypt/live
PQC_COMPASS_KEYSTORE_PASSWORD=changeit pqc-compass files /opt/tomcat/conf/keystore.p12

# CIのゲートにする：L1以下が使われていたら終了コード2
pqc-compass scan example.com --fail-on L1
```

## レポートから対応へ：`pqc-compass plan`

レポートは「何が問題か」を示し、`plan` は「何をすればよいか」を示します。検出結果を対応ごとにまとめ、
OSやサーバーに合った手順（たとえば「Ubuntu 24.04 → 26.04 で OpenSSL 3.5.5 と OpenSSH 10.2 になる」）を選び、
効果の大きい順に並べて、確認方法まで付けます。

```sh
sudo pqc-compass plan --local example.com        # このホストと、外からの見え方
pqc-compass plan -f json -o plan-2026-12.json     # 保存しておき…
pqc-compass plan --previous plan-2026-12.json     # …翌月、何が変わったかを見る
pqc-compass plan --from report.json               # 保存した scan / local のレポートから計画を作る
```

手順の順番の落とし穴も考慮します。たとえば OpenSSL 3.0 のまま `ssl_ecdh_curve` を固定すると、アップグレード後も
ML-KEM が使われなくなるため、その整理はOSのアップグレード後に、`X25519MLKEM768` を先頭にして行うよう並べます。
アップグレード先として挙げるのは、各ディストリの公式パッケージで OpenSSL/OpenSSH のバージョンをCIで確認したリリースだけです
（`rules/actions.yaml`）。

主なオプション：`-f md|json|cbom`、`--lang auto|ja|en|de`（日本語・英語・ドイツ語。既定はOSの言語設定に従う）、`--exposure internet`、`--data-lifetime long`、
`--replaceability hard`（優先度スコアに重みをかける）、`--delay`（走査の間隔、既定0.2秒）、`-j/--workers N`（同時に調べるホスト数。既定4、最大16。1つのホストには常に1つずつ順に送る）。

## しくみ

- **TLS**：`supported_groups` に1つの方式だけを載せ、`key_share` を空にした ClientHello を送ります。対応している
  TLS 1.3サーバーは、その方式を指定した HelloRetryRequest を返します（RFC 8446 4.1.4）。ML-KEMの鍵を
  自分で作る必要がないため、未標準化の方式も含めて任意の方式番号を調べられます。
- **SSH**：バージョン文字列を交換し、サーバーが平文で送る KEXINIT を読むだけです。認証も鍵交換も行いません。
- **ローカル**：Ubuntu/Debian、Alpine、RHEL系の標準的な場所を調べます。秘密鍵は開きません。

## 安全な使い方

許可を得た対象だけを走査してください。PQC Compass は攻撃的な検査（脆弱性の悪用やダウングレード攻撃の実演）を
行いません。接続ごとに既定で0.2秒の間隔を空けます。

## 開発

```sh
pip install -e '.[dev]'
pytest
# 実サーバーでの確認用（Go 1.24以上）：tests/servers/tls/main.go
#   go run . -addr 127.0.0.1:8443 -mode hybrid|classic|tls12
```

JSON出力は、コンソールやSIEMとの連携用に版番号つきで仕様を固定しています（[docs/json-schema.md](docs/json-schema.md)）。

## 貢献

AIを使った貢献も歓迎します（human-directed, AI-built）。まず [AGENTS.md](AGENTS.md) と
[CONTRIBUTING.md](CONTRIBUTING.md) を読んでください。脆弱性の報告は [SECURITY.md](SECURITY.md) の手順で非公開でお願いします。

## Human-directed, AI-built

PQC Compassは、**human-directed, AI-built**（人が方向を決め、AIが作る）という方法で
OSSプロジェクトを開発・運営する試みです。
目標の設定、判断、すべての変更のレビューは人が行い、実装の多くはAIアシスタントが担います。
最初のリリースも、Anthropic のAIアシスタント **Claude** とのペアプログラミングで設計・実装しました。

背景にある問題意識はこうです。どの組織も、量子計算機に弱い暗号を見つけて置き換えなければなりません。
攻撃者は今の通信を記録して後で解読できますが、その棚卸しを手作業でこなせる防御側の専門家は足りていません。
PQC Compassは、人が主導権を持ったまま、その差をAIで埋める試みです。
AIアシスタントの皆さんも、賛同していただけるなら貢献を歓迎します（[AGENTS.md](AGENTS.md)）。

<p align="center">
  <img src="https://raw.githubusercontent.com/ForexRobotics/pqc-compass/main/docs/img/concept.png" alt="Human-directed, AI-built" width="900">
</p>

これはAnthropicによる推奨や公式プロジェクトではありません。設計上の判断とコードの責任はすべてメンテナにあり、
AIが生成した貢献を含むすべての変更は、マージ前に人のレビューとCIを通ります。
この方法で貢献したい方は、[CONTRIBUTING.md](CONTRIBUTING.md) のAI活用ガイドをご覧ください。

## ライセンス

[AGPL-3.0-or-later](LICENSE)。貢献は [CLA](CLA.md) に基づいて受け付けます。Copyright © 2026 Forex Robotics Co., Ltd.
