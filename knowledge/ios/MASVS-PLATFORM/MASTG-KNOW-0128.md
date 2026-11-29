---
masvs_category: MASVS-PLATFORM
platform: ios
title: Bonjour (Bonjour)
---

[Bonjour](https://developer.apple.com/bonjour/) は、マルチキャスト DNS (mDNS) および DNS Service Discovery (DNS-SD) に基づく、Apple のゼロコンフィギュレーションネットワーキング実装です。これは、アプリが、手動設定や中央ディレクトリサーバーを必要とせずに、ローカルネットワーク上でサービスを公開や探索できるようになります。

## App Store アプリにおける Bonjour の使い方

App Store アプリは Bonjour を使用して、同一ローカルネットワーク上の他のデバイスやサービス (他の iOS デバイス、Mac、スマートフォームアクセサリ、サードパーティハードウェアなど) を探索および接続できます。主なユースケースには以下があります。

- 対応する Mac アプリやローカルサーバーの探索と接続。
- 同一ローカルネットワーク上の iOS デバイス間でのピアツーピア通信。
- プリンタ、メディアプレイヤー、IoT ハードウェアなど、ネットワークアクセス可能なデバイスとの連携。

## API

iOS は Bonjour 用に主に二つの API セットを提供しています。

- **[`NetService`](https://developer.apple.com/documentation/foundation/netservice) / [`NetServiceBrowser`](https://developer.apple.com/documentation/foundation/netservicebrowser)**: サービスの公開および探索のための従来の Foundation API です。Apple DTS では、古い Bonjour API が非推奨とされ、新規開発には Network フレームワークを推奨することを記しています。
- **[`NWBrowser`](https://developer.apple.com/documentation/network/nwbrowser) / [`NWListener`](https://developer.apple.com/documentation/network/nwlistener)**: 現代の Network フレームワークの API です。`NWListener` はサービスを公開します。`NWBrowser` はタイプによってサービスを探索します。

サービスタイプは `_<name>._tcp` または `_<name>._udp` という形式に従います (例: `_myapp._tcp`)。

## ローカルネットワークへのアクセスパーミッション

iOS 14 以降、Bonjour 経由を含む、ローカルネットワークにアクセスするアプリは、アクセスが必要な理由を説明するために `Info.plist` に [`NSLocalNetworkUsageDescription`](https://developer.apple.com/documentation/bundleresources/information_property_list/nslocalnetworkusagedescription) を含める必要があります。システムはユーザーにパーミッションのプロンプトを表示します。

また、Bonjour を使用するアプリはブラウズするサービスタイプを `Info.plist` 内の [`NSBonjourServices`](https://developer.apple.com/documentation/bundleresources/information-property-list/nsbonjourservices) キーの下で宣言する必要もあります。

```xml
<key>NSBonjourServices</key>
<array>
    <string>_myapp._tcp</string>
</array>
````

必要なローカルネットワークのプライバシー宣言なしでは、Bonjour によるブラウジングやローカルネットワークアクセスが失敗したり、システムによってブロックされる可能性があります。

## スコープと制約

- Bonjour はローカルネットワークでのサービス探索を目的としています。インターネットスケールの探索やそれ自体による横断を提供していません。
- Bonjour 探索は後続の接続を暗号化や認証していません。アプリは、TLS などのトランスポートセキュリティを適用すること、およびピアを認証することについての責任があります。
- ローカルネットワークのパーミッションは、単一の Bonjour サービスタイプではなく、アプリへのローカルネットワークアクセスを付与します。アプリは依然として、探索する Bonjour サービスタイプを宣言し、ローカルネットワークの使用を最小限に抑える必要があります。
