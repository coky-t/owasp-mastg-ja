---
masvs_category: MASVS-PLATFORM
platform: ios
title: ファイル調整 API (File Coordination APIs)
---

ファイル調整 API は、ファイルやディレクトリへの安全で同時並行的なアクセスを調整するためのメカニズムを提供します。これは、アプリやその拡張など、複数のプロセスやオブジェクトがアプリグループコンテナ内の共有ファイルを読み書きする場合に特に重要です ([アプリグループ (App Groups)](MASTG-KNOW-0125.md) 参照)

ファイル調整は主に二つのクラスを通じて実装されます。

- **[`NSFileCoordinator`](https://developer.apple.com/documentation/foundation/nsfilecoordinator)**: ファイルやディレクトリへの読み書きを、関与するファイルプレゼンタ間で調整します。呼び出し側はそれを使用して、ファイルにアクセスする前にその意図を宣言し、システムは競合する調整済みアクセスをシリアライズできます。
- **[`NSFilePresenter`](https://developer.apple.com/documentation/foundation/nsfilepresenter)**: ファイルやディレクトリに変更があった際に通知を受け取りたいオブジェクトによって採用されるプロトコルです。プレゼンタはファイル調整システムに登録され、調整済みアクセスを通じて行われた変更についてコールバックを受け取ります。

共有ファイルを読み取りや書き込みする前に、プロセスはそのアクセスを調整ブロックで囲みます。

```swift
let coordinator = NSFileCoordinator(filePresenter: nil)
coordinator.coordinate(readingItemAt: fileURL, options: [], error: nil) { url in
    // Read the file at `url`
}
```

書き込みには以下のようにします。

```swift
coordinator.coordinate(writingItemAt: fileURL, options: .forReplacing, error: nil) { url in
    // Write to the file at `url`
}
```

`NSFileCoordinator` メソッドは呼び出し元スレッド上で同期的に実行します。システムは競合する調整済みアクセスをシリアライズし、関連する変更について登録済み `NSFilePresenter` オブザーバーに通知します。

## スコープと制約

- ファイル調整は、ファイル調整システムを使用する、協調するプロセスやオブジェクト間においてのみ意味があります。調整されていないファイルアクセスはこの調整メカニズムをバイパスします。
- 調整は、外部ドキュメント、ドキュメントベースのアプリ、およびメインアプリとその拡張が同じファイルにアクセスする可能性のあるアプリグループ共有コンテナで、一般的に使用されます。
- [`UIDocument`](https://developer.apple.com/documentation/uikit/uidocument) または `NSDocument` を使用する場合、ファイル調整はドキュメントクラスによって自動的に管理されます。
- アプリ拡張では、Apple は  [iOS 9 以降での共有データへのアクセスに `NSFileCoordinator` が直接使用できる](https://developer.apple.com/library/archive/documentation/General/Conceptual/ExtensibilityPG/ExtensionScenarios.html) としていますが、拡張がバックグラウンドに移行する際には `NSFilePresenter` オブジェクトを削除しなければなりません。
