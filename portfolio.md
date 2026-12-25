---
schemaVersion: 1
color: "#7a4a8c"
initials: "hd"
cat:
  ja: "監視ダッシュボード / Go（試験版）"
  en: "Monitoring Dashboard / Go (pre-release)"
tagline:
  ja: "何台ものサーバーの様子を、1 つの画面で見る。"
  en: "Check on all your servers from one screen."
short:
  ja: "複数のサーバーの状態を 1 つの画面で見るダッシュボード。試験版で、配っているのはソースだけです。"
  en: "A dashboard for watching several servers from one screen. Pre-release: source only, no prebuilt binaries."
tech: ["Go", "SQLite", "HMAC", "Self-hosted"]
store: null
live: null
guide: null
featured: false
features:
  - icon: "▦"
    title: { ja: "サーバーごとのカード", en: "Cards for each server" }
    desc:  { ja: "ディスク・サービス・証明書の期限・バックアップなど、サーバーから届いた報告をカードで見る。", en: "Disk, services, certificate expiry, backups and more, shown as cards built from what each server reports." }
  - icon: "◷"
    title: { ja: "報告が止まったら知らせる", en: "Tells you when reports stop" }
    desc:  { ja: "サーバーからの報告が途切れると、画面で赤くし、メールで知らせる（メールの設定が要る）。戻ったときも知らせる。", en: "When a server stops reporting, it turns red and an alert goes out by mail (you set up the mail server). You also hear when it comes back." }
  - icon: "◇"
    title: { ja: "署名つきの報告だけを受け取る", en: "Accepts signed reports only" }
    desc:  { ja: "送る側は姉妹の heartpost。サーバーごとの鍵で署名した報告を、許可した接続元からだけ受け取る。", en: "The sender is the sibling project heartpost. Reports are signed with a key per server and accepted only from the addresses you allow." }
---
## ja

複数のサーバーの状態を、1 つの画面で見るためのダッシュボードサーバーです。サーバーからの報告は、姉妹のプロジェクト [heartpost](https://github.com/ishizakahiroshi/heartpost) が送ります。

**試験版です。** 配っているのはソースだけで、すぐに動く実行ファイルはありません。自分の責任で試してください。

- 使うには、Go でソースから組み立て、設定ファイルと鍵を自分で用意します
- 確かめたのは、作り物のデータを使った Windows と Linux での動作です。更新やサービスの操作など本番のサーバーを変える機能と、本物のメールサーバーでの通知は、まだ確かめていません
- カードで見られるのは、送る側から届いた項目だけです
- 1 台だけで動かす前提です。サーバーを再起動すると、全員がログインし直しになります

確かめた範囲と、まだ確かめていない範囲は、[README の Status](https://github.com/ishizakahiroshi/heartdesk#status) にまとめています。

## en

heartdesk is a dashboard server for watching several servers from one screen. The reports come from the sibling project [heartpost](https://github.com/ishizakahiroshi/heartpost), which runs on each server you watch.

**This is a pre-release.** Only the source is published; there are no prebuilt binaries. Use it at your own risk.

- To use it, you build it from source with Go and write the configuration files and keys yourself
- It has been checked on Windows and Linux with made-up data. Operations that change a real server, such as updates and service control, and alert mail through a real mail server have not been checked yet
- Cards show only what the sender reports. Anything it does not send shows as unavailable
- It expects a single instance, and restarting it signs everyone out

See [Status in the README](https://github.com/ishizakahiroshi/heartdesk#status) for what has and has not been checked.
