class Mailberth < Formula
  desc "Self-hosted SMTP and IMAP server backed by SQLite"
  homepage "https://github.com/vantalter/mailberth"
  url "https://github.com/vantalter/mailberth.git",
      revision: "13ba07db2a79eb31084ac64e1b1ea1ea49d35ab6"
  version "0.1.0-dev"
  license any_of: ["MIT", "Apache-2.0"]
  head "https://github.com/vantalter/mailberth.git", branch: "main"

  depends_on "cmake" => :build
  depends_on "rust" => :build

  def fetch
    system "cargo", "fetch", *std_cargo_fetch_args
  end

  def install
    # Use the same default config for interactive commands and brew services.
    inreplace "src/main.rs", "/etc/minimaild/config.toml", (pkgetc/"config.toml").to_s
    system "cargo", "install", *std_cargo_args, "--no-track"

    pkgshare.install "config/example.toml"
    cp pkgshare/"example.toml", "config.toml"
    inreplace "config.toml" do |s|
      s.gsub! "/var/lib/minimaild", (var/"mailberth").to_s
      s.gsub! "/run/minimaild", (var/"mailberth/run").to_s
      s.gsub! "/etc/minimaild", pkgetc.to_s
    end
    pkgetc.install "config.toml"
  end

  def caveats
    <<~EOS
      Experimental preview for isolated testing with synthetic mail.
      Review #{pkgetc}/config.toml. Mail listeners and relay delivery start disabled.
      Run `minimaild init` once as the service user, then `minimaild doctor`.
      Back up #{var}/mailberth before upgrading.
    EOS
  end

  service do
    run [opt_bin/"minimaild", "serve"]
    keep_alive successful_exit: false
    error_log_path var/"log/mailberth.log"
  end

  test do
    assert_equal "minimaild #{version}", shell_output("#{bin}/minimaild --version").strip unless build.head?
    assert_includes shell_output("#{bin}/minimaild --help"), (pkgetc/"config.toml").to_s

    # Never use the operator's config or database in a formula test.
    config = (pkgshare/"example.toml").read
    config.sub! "/var/lib/minimaild", (testpath/"data").to_s
    config.sub! "/run/minimaild", (testpath/"run").to_s
    (testpath/"config.toml").write config
    system bin/"minimaild", "--config", "config.toml", "init"
    assert_path_exists testpath/"data/mail.sqlite3"
    assert_match "database checks passed", shell_output("#{bin}/minimaild --config config.toml doctor")
  end
end
