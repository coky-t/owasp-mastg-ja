---
masvs_category: MASVS-RESILIENCE
platform: ios
title: ストレージ完全性チェック (Storage Integrity Checks)
best-practices: [MASTG-BEST-0065]
---

アプリは、HMAC や暗号署名を算出して、使用する前ごとにその値を検証することで、デバイス上に保存するデータ (たとえば、Keychain、`UserDefaults`/`NSUserDefaults`、データベースなど) を保護できます。これは、たとえば脱獄済みデバイス上で、バックアップを通じて、あるいはアプリのデータディレクトリを直接操作することで、保存データが変更されているかどうかをアプリが検出できるようにします。アプリ自身の実行可能コードの完全性検証については、[ソースコード完全性チェック (Source Code Integrity Checks)](MASTG-KNOW-0140.md) を参照してください。

よくあるアプローチとしては Keychain に保持した鍵を用いて CommonCrypto から `CCHmac` を使用します。

```objectivec
// Generate HMAC
NSMutableData* actualData = [getData];
NSData* key = [getKey];  // key retrieved from the Keychain
NSMutableData* digestBuffer = [NSMutableData dataWithLength:CC_SHA256_DIGEST_LENGTH];
CCHmac(kCCHmacAlgSHA256, [key bytes], (CC_LONG)[key length], [actualData bytes], (CC_LONG)[actualData length], [digestBuffer mutableBytes]);
[actualData appendData: digestBuffer];
```

検証では HMAC を再計算し、それを保存した値と比較します。

```objectivec
// Verify HMAC
NSData* hmac = [data subdataWithRange:NSMakeRange(data.length - CC_SHA256_DIGEST_LENGTH, CC_SHA256_DIGEST_LENGTH)];
NSData* actualData = [data subdataWithRange:NSMakeRange(0, (data.length - hmac.length))];
NSMutableData* digestBuffer = [NSMutableData dataWithLength:CC_SHA256_DIGEST_LENGTH];
CCHmac(kCCHmacAlgSHA256, [key bytes], (CC_LONG)[key length], [actualData bytes], (CC_LONG)[actualData length], [digestBuffer mutableBytes]);
return [hmac isEqual: digestBuffer];
```

代替として、[Security フレームワーク](https://developer.apple.com/documentation/security) は保存したデータの非対称署名のための `SecKeyCreateSignature` および `SecKeyVerifySignature` を提供しています。

データが暗号化と MAC 化を併用される場合、[Encrypt-then-MAC](https://web.archive.org/web/20210804035343/https://cseweb.ucsd.edu/~mihir/papers/oem.html "Authenticated Encryption: Relations among notions and analysis of the generic composition paradigm") という順序付けすることで、より強力な完全性保証を提供します。HMAC は平文ではなく暗号文に対して計算されます。

脱獄済みデバイスでは、Keychain から HMAC 鍵を抽出したり、実行時に検証関数を横取りすることで、これらのチェックが回避される可能性があります。
