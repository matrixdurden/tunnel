# tunnel

- Programın ne yaptığı, komutları ve nasıl çalıştığı `README.md`'dedir; açık işler `todo.md`'dedir, biten iş oradan
  silinir.
- Temiz oda: sing-box'ın ve başka VPN motorlarının kodu okunmaz. Yöntemler açık belgelerden ve gerçek trafikten
  öğrenilir; kitaplık kullanmak serbesttir, başka bir programın kodunu çevirmek değildir.
- Kod, yorumlar, çıktılar ve `README.md` İngilizcedir; `CLAUDE.md` ve `todo.md` Türkçedir.
- Kayıttan önce Linux'ta ve Windows'ta (`--target x86_64-pc-windows-gnu`) `cargo clippy --all-targets` uyarı vermez ve
  `cargo test` geçer.
- Uçtan uca deneme geliştirme makinesinin ağını değiştirmez: istemci ayrı bir ağ alanında (`ip netns`) `tunnel run
  client` ile koşar, deneme bitince ağ alanı ve geçici yönlendirme silinir. Geliştirme makinesinde `tunnel dpi`
  sürekli açıktır: uçtan uca deneme önce `tunnel off` ile kapatır, bitince `tunnel dpi` ile yeniden açar (ağ alanındaki
  istemci aynı kayıt dosyasına yazar). `tunnel on` geliştirme makinesinde açılmaz.
- DPI'ın aşıldığı engelli bir siteyle ölçülür (bugün `discord.com`): tünelsiz açılmaz, tünelle açılır. DNS'in
  HTTPS'ten geçtiği ayrıca sınanır (`cargo test -- --ignored`): yedek yol olan düz DNS bir hatayı gizleyebilir.
- Windows geliştirme makinesinde, sanal makinede denenir (QEMU, Microsoft'un Windows Server değerlendirme sürümü, içeriye SSH);
  deneme bitince sanal makine ve dosyaları silinir. Uzun deneme sanal makinenin içinde zamanlanmış görevle koşar ve
  sonucunu dosyaya yazar: SSH oturumu kapanınca başlattığı süreçler de kapanır.
- Bir sorun önce kayıtta ve raporda aranır (`tunnel report`): kayıt çökmenin nedenini de yazar.
- Servislerin adı `tunnel-client` ve `tunnel-server`'dır: Windows'ta `tunnel` adlı bir Microsoft sürücüsü vardır.
  Program kendisine ait olmayan bir servise, kurala ya da dosyaya dokunmaz.
- SSH yolu yalnızca `authorized_keys2`'ye kendi adıyla (`tunnel-server`) bir satır yazar; `authorized_keys`'e ve SSH'ın
  ayarına dokunmaz. SSH'ın portunu paylaşmak yalnızca kendi nft tablosunu (`tunnel_share`) kurar; sunucu durunca
  tablo kalkar ve SSH portunu geri alır.
- `wintun/` wintun.net'in 0.14.1 sürümüdür, değiştirilmez; yalnızca onu API'siyle kullanan programla ve lisans
  dosyasıyla birlikte dağıtılır.
- Depo GitHub'da herkese açıktır (`matrixdurden/tunnel`): ona kişi adı, makine adı ya da sır girmez. Sürüm
  etiketle çıkar (`vX.Y.Z`, önce `Cargo.toml`'daki sürüm); GitHub Actions denetler, derler, yayımlar ve kurulum
  komutlarını Linux'ta ve Windows'ta dener (`.github/workflows/release.yml`).
- Kayıt `justrises` adıyla yapılır, e-posta ve yapay zekâ satırı yazılmaz.
