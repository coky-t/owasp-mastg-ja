---
masvs_category: MASVS-PLATFORM
platform: ios
title: Core Bluetooth (Core Bluetooth)
available_since: 5
---

[Core Bluetooth](https://developer.apple.com/documentation/corebluetooth) は Bluetooth Low Energy (BLE) 通信のための iOS フレームワークです。アプリはそれを使用して、フィットネストラッカー、医療センサー、スマートホームハードウェア、コンパニオンデバイスといった、BLE 周辺機器を検出し、接続し、データを交換します。

## API

アプリは主に以下の二つのマネージャクラスを通じて BLE とやり取りします。

- **[`CBCentralManager`](https://developer.apple.com/documentation/corebluetooth/cbcentralmanager)**: BLE ペリフェラルのスキャン、検出、接続を行います。接続後は、アプリが GATT キャラクタリスティックの読み取り、書き込み、サブスクライブを行い、データを交換します。
- **[`CBPeripheralManager`](https://developer.apple.com/documentation/corebluetooth/cbperipheralmanager)**: アドバタイジング、GATT サービスおよびキャラクタリスティックの公開、接続されたセントラルからの読み取り、書き込み、サブスクリプションリクエストへの応答により、ローカルデバイスを BLE ペリフェラルとして機能します。

データは GATT サービスおよびキャラクタリスティックを通じて交換されます。キャラクタリスティックは、ペリフェラルでの定義に応じて、読み取り、書き込み、通知、指示といった操作をサポートできます。

## パーミッション

iOS 13 以降用にリンクされたアプリは `Info.plist` 内に [`NSBluetoothAlwaysUsageDescription`](https://developer.apple.com/documentation/bundleresources/information_property_list/nsbluetoothalwaysusagedescription) を宣言する必要があります。アプリが初めて Bluetooth を使用しようとする際、システムはパーミッションプロンプトを表示します。

古いアプリでは、iOS 6 から iOS 13 にかけて [`NSBluetoothPeripheralUsageDescription`](https://developer.apple.com/documentation/bundleresources/information_property_list/nsbluetoothperipheralusagedescription) が使用されていました。

バックグラウンドでの Bluetooth には、アプリの役割に応じて、[`UIBackgroundModes`](https://developer.apple.com/documentation/bundleresources/information_property_list/uibackgroundmodes) キーに `bluetooth-central` または `bluetooth-peripheral` を用いる必要があります。バックグラウンドでのスキャンやアドバタイジングには追加のシステム制限を適用します。
