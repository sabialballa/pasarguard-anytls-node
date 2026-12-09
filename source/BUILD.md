# ساخت نود از سورس

این پروژه یک تغییر مستقل روی [PasarGuard Node](https://github.com/PasarGuard/node/tree/739eab94a9343d9f0035baf7162796844109f4c4) است و به پروژه‌های اصلی وابستگی سازمانی ندارد. نسخهٔ پایهٔ نود 0.5.7 است. پیاده‌سازی AnyTLS از کتابخانهٔ [sing-box](https://github.com/SagerNet/sing-box/tree/v1.14.4) نسخهٔ 1.14.4 استفاده می‌کند. فایل LICENSE و اعلان LICENSE-sing-box را ببینید.

فایل `node.zip` سورس کامل نود با تغییرات و تست‌ها را دارد. اگر از مخزن بالادستی استفاده می‌کنید، ابتدا به تغییر زیر بروید و پچ را یک بار اعمال کنید.

```bash
git clone https://github.com/PasarGuard/node.git upstream
git -C upstream checkout --detach 739eab94a9343d9f0035baf7162796844109f4c4
git -C upstream apply ../source/node.patch
```

برای ساخت از آرشیو در ریشهٔ این مخزن با Go 1.27.3 اجرا کنید.

```bash
sha256sum -c SHA256SUMS
unzip source/node.zip
cd node
go mod download
go mod verify
go test ./backend/singbox
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -buildvcs=false -trimpath -ldflags '-s -w' -o pg-node ./cmd/node
```

فایل فشردهٔ توزیع در `dist` برای Linux amd64 است. شناسهٔ فایل اجرایی پس از باز کردن فشرده‌سازی با SHA-256 برابر است با

```text
c64cde0953555cc9f9ccfe9c5a72573335c35a1830cb57d45f883d5fc160be09
```

ساخت مجدد ممکن است به‌دلیل فرادادهٔ ساخت، محیط یا نسخهٔ ابزار خروجی متفاوتی بدهد. تصویر پایهٔ Docker برای اجرای نود، Xray و فایل‌های جانبی آن را فراهم می‌کند.

این نود به پنلی نیاز دارد که بخش `singBox.inbounds` را در پروفایل می‌شناسد و خروجی اشتراک AnyTLS تولید می‌کند. این مخزن فایل‌های نصب پنل، اطلاعات کاربران یا کلیدهای سرور را شامل نمی‌شود.

