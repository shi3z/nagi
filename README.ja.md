# Nagi

バイブコーディングに最適化されたタッチフレンドリーなWebベースターミナル。ハードウェアキーボードなしでiPad/iPhoneからターミナルにアクセスし、ソファ、ベッド、カフェなど、どこからでもコーディングを楽しめます。

tmuxやClaude Codeなどのフルスクリーンアプリケーションに対応。

> **セキュリティ**: トークン認証がデフォルトで有効です。Tailscale認証にも対応しており、Tailnetwork内から安全にアクセスできます。

<img src="images/mainvisual.png" width="600">

## 特徴

- **タッチ操作対応**: ハードウェアキーボードなしでも操作可能
- **特殊キーボタン**: Ctrl, Alt, Esc, Tab, Enter, 矢印キー等
- **tmuxサポート**: tmux操作用のクイックボタンパネル
- **tmux一覧**: すべてのtmuxウィンドウを縮小表示で一覧し、選んだものを拡大して切り替え（Ctrl+Shift+S）
- **ファイラー**: ファイル閲覧、シンタックスハイライト付きソースコード表示、動画・画像再生
- **カラーテーマ**: ダーク/ライトモード切替、12色のアクセントカラー
- **カスタムボタン**: コマンドボタンを追加可能（デフォルト: yes, commit & push）
- **日本語入力**: テキスト入力モーダルで長文入力に対応
- **自動コマンド実行**: 接続時に指定コマンドを自動実行
- **トークン認証**: 自動生成トークンで安全にアクセス
- **Tailscale認証**: Tailscaleネットワーク経由でゼロコンフィグ認証
- **QRコード**: スマホでスキャンして即座に接続
- **xterm.js**: フル機能のターミナルエミュレーション

## tmux一覧

<img src="images/tmux-overview.gif" width="800">

**Ctrl+Shift+S**（または **Sess** ボタン）で、全セッションのすべてのtmuxウィンドウが縮小表示で並びます。表示はリアルタイムに更新されます。

- **矢印キー**: 選択を移動
- **Enter**（または縮小画面をタップ）: そのウィンドウを拡大して切り替え
- **Esc** / **Ctrl+Shift+S**: 一覧を閉じる
- **Shift+Alt+←/→**: 一覧を開かずに前/次のtmuxウィンドウへ切り替え
- **Next** ボタン: ワンタップで次のtmuxウィンドウへ（セッションをまたいで巡回）

## ファイラー

<img src="images/nagi-filer.png" width="600">

右上の **Files** ボタンをクリックすると、サイドパネル型のファイラーが開きます。

- **ディレクトリ移動**: フォルダをタップして移動、↑ボタンで上の階層へ
- **シンタックスハイライト**: highlight.jsによるソースコード表示（Python, Go, Rust, TypeScript等）
- **動画ストリーミング**: シーク対応の動画再生
- **画像ビューア**: フルスクリーン対応の画像表示
- **隠しファイル**: チェックボックスで表示/非表示を切り替え

## インストール

### ワンライナー (推奨)

```bash
curl -fsSL https://raw.githubusercontent.com/shi3z/nagi/main/install.sh | bash
```

Python 3.10以上(または [uv](https://docs.astral.sh/uv/))と、git か curl が必要です。`~/.nagi/app` にインストールされ、`~/.local/bin` に `nagi` コマンドが作られます。npm は不要です。

アップデートは、新しいバージョンが出たときにブラウザに表示されるバナーの **Update** を押すか、同じコマンドをもう一度実行します。

### npm

```bash
npm install -g nagi-terminal
```

### 手動インストール

```bash
git clone https://github.com/shi3z/nagi.git
cd nagi
uv sync
```

## 使い方

### ワンライナー版 / npm版

```bash
nagi
nagi -p 8080  # ポート指定
nagi -c /path/to/config.json  # 設定ファイル指定
```

### 手動版

```bash
uv run python main.py
```

起動時にアクセスURLとQRコードが表示されます。スマホでQRコードをスキャンして即座に接続できます。

## 設定

`config.json` で設定可能:

```json
{
    "startup_command": "tmux a || tmux new",
    "shell": "/bin/bash",
    "port": 8765,
    "auth": {
        "mode": "tailscale",
        "allowed_users": []
    }
}
```

| 設定 | 説明 | デフォルト |
|------|------|------------|
| `startup_command` | 接続時に自動実行するコマンド | `tmux a \|\| tmux new` |
| `shell` | 使用するシェル | `/bin/bash` |
| `port` | 待ち受けポート | `8765` |
| `token` | 固定アクセストークン（任意） | 起動時にランダム生成 |
| `auth.mode` | 認証モード: `token` または `tailscale` | `token` |
| `auth.allowed_users` | 許可するTailscaleユーザー（空=全員） | `[]` |

### 認証モード

**トークンモード**（デフォルト）: 自動生成または固定トークンを使用。起動時にQRコードが表示されます。

**Tailscaleモード**: Tailscaleネットワーク経由で認証。トークン不要 - 同じTailnetに参加しているユーザーのみアクセス可能。Tailnet外からのアクセスは完全にブロックされます。

```json
{
    "auth": {
        "mode": "tailscale",
        "allowed_users": ["user@example.com"]
    }
}
```

環境変数 `NAGI_TOKEN` を設定することで固定トークンを使用することもできます（トークンモードのみ）。

## コントロールパネル

### 基本キー
- **Ctrl** / **Alt**: モディファイアキー（トグル）
- **Esc** / **Tab** / **Enter**: 特殊キー
- **矢印キー**: カーソル移動
- **Home** / **End** / **PgUp** / **PgDn**: ナビゲーション

### ショートカット
- **^C**: 中断 (Ctrl+C)
- **^D**: EOF (Ctrl+D)
- **^Z**: サスペンド (Ctrl+Z)

### tmuxパネル
`tmux`ボタンで展開:
- **c**: 新規ウィンドウ
- **n** / **p**: 次/前のウィンドウ
- **d**: デタッチ
- **%** / **"**: 縦/横分割
- **o**: ペイン切替
- **z**: ズーム
- **[**: コピーモード

### テキスト入力
`Text`ボタンで入力モーダルを開き、長文や日本語をペーストしてターミナルに送信。

### カラーテーマ
`🎨`ボタンでテーマセレクターを開きます。ダーク/ライトモードと12色のアクセントカラーから選択可能。設定はブラウザに保存されます。

### カスタムボタン
`Cmd`ボタンでカスタムコマンドボタンを表示/非表示。デフォルトで`yes`と`commit & push`ボタンが用意されています。

パネル内の **+** ボタンでコマンドを追加できます。送信する文字列(必要ならボタン名と、送信後にEnterを押すかどうか)を入力するだけです。追加したコマンドはサーバー側の `~/.nagi/commands.json` に保存されるので、どの端末からでも使えます。**Edit** を押してコマンドを選ぶと、並べ替え(◀ ▶)、内容の変更(Change)、削除(Delete)ができます。

レイアウトまで細かく決めたい場合は `~/.nagi/buttons.html` を作成:

```html
<div class="button-row">
    <button class="btn" data-cmd="yes">yes</button>
    <button class="btn" data-cmd="commit &amp; push">commit & push</button>
    <button class="btn" data-ctrl="c">^C</button>
</div>
```

使用可能な属性:
| 属性 | 説明 | 例 |
|------|------|-----|
| `data-cmd` | コマンド実行（Enter付き） | `data-cmd="ls -la"` |
| `data-send` | テキスト送信（`\n`で改行） | `data-send="hello\n"` |
| `data-ctrl` | Ctrl+キー送信 | `data-ctrl="c"` |

## 要件

- Python 3.10+
- FastAPI
- uvicorn
- websockets

## ライセンス

MIT
