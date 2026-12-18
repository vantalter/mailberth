class MailberthCli < Formula
  desc "Self-hosted SMTP and IMAP server backed by SQLite"
  homepage "https://github.com/vantalter/mailberth"
  url "https://github.com/vantalter/mailberth.git",
      revision: "3339db34e06bcc9f463261cfd56a17d8ba5a29c2"
  version "0.1.0-dev"
  license any_of: ["MIT", "Apache-2.0"]
  head "https://github.com/vantalter/mailberth.git", branch: "main"

  depends_on "cmake" => :build
  depends_on "rust" => :build

  def fetch
    system "cargo", "fetch", *std_cargo_fetch_args
  end

  def install
    config_dir = etc/"mailberth"

    # Use the same default config and CLI name for interactive commands and
    # brew services.
    inreplace "src/main.rs" do |s|
      s.gsub! "/etc/minimaild/config.toml", (config_dir/"config.toml").to_s
      s.gsub! "#[command(version, about)]",
              "#[command(name = \"mailberth\", version, about)]",
              audit_result: false
    end

    system "cargo", "install", *std_cargo_args(root: libexec), "--no-track"
    bin.install libexec/"bin/minimaild" => "mailberth"

    pkgshare.install "config/example.toml"
    cp pkgshare/"example.toml", "config.toml"
    inreplace "config.toml" do |s|
      s.gsub! "/var/lib/minimaild", (var/"mailberth").to_s
      s.gsub! "/run/minimaild", (var/"mailberth/run").to_s
      s.gsub! "/etc/minimaild", config_dir.to_s
    end
    config_dir.install "config.toml"
  end

  def caveats
    <<~EOS
      Experimental preview for isolated testing with synthetic mail.
      Review #{etc}/mailberth/config.toml. Mail listeners and relay delivery start disabled.
      Run `mailberth init` once as the service user, then `mailberth doctor`.
      Back up #{var}/mailberth before upgrading.
    EOS
  end

  service do
    run [opt_bin/"mailberth", "serve"]
    keep_alive successful_exit: false
    error_log_path var/"log/mailberth.log"
  end

  test do
    assert_equal "mailberth #{version}", shell_output("#{bin}/mailberth --version").strip unless build.head?
    assert_includes shell_output("#{bin}/mailberth --help"), (etc/"mailberth/config.toml").to_s

    # Never use the operator's config or database in a formula test.
    config = (pkgshare/"example.toml").read
    config.sub! "/var/lib/minimaild", (testpath/"data").to_s
    config.sub! "/run/minimaild", (testpath/"run").to_s
    (testpath/"config.toml").write config
    system bin/"mailberth", "--config", "config.toml", "init"
    assert_path_exists testpath/"data/mail.sqlite3"
    assert_match "database checks passed", shell_output("#{bin}/mailberth --config config.toml doctor")
  end
end
