# Template: scripts/render-manifests.sh fills @VERSION@ and @SHA_*@ on release.
class Paddock < Formula
  desc "Plant fake credentials, catch whatever steals them"
  homepage "https://openpaddock.dev"
  version "@VERSION@"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/brandongraff-dev/Paddock/releases/download/v@VERSION@/paddock_@VERSION@_darwin_arm64.tar.gz"
      sha256 "@SHA_DARWIN_ARM64@"
    end
    on_intel do
      url "https://github.com/brandongraff-dev/Paddock/releases/download/v@VERSION@/paddock_@VERSION@_darwin_amd64.tar.gz"
      sha256 "@SHA_DARWIN_AMD64@"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/brandongraff-dev/Paddock/releases/download/v@VERSION@/paddock_@VERSION@_linux_arm64.tar.gz"
      sha256 "@SHA_LINUX_ARM64@"
    end
    on_intel do
      url "https://github.com/brandongraff-dev/Paddock/releases/download/v@VERSION@/paddock_@VERSION@_linux_amd64.tar.gz"
      sha256 "@SHA_LINUX_AMD64@"
    end
  end

  def install
    bin.install Dir["paddock_*/paddock"].first => "paddock"
  end

  service do
    run [opt_bin/"paddock", "daemon"]
    keep_alive true
    log_path var/"log/paddock.log"
    error_log_path var/"log/paddock.log"
  end

  def caveats
    <<~EOS
      Arm your decoys:   paddock arm
      Remove them all:   paddock disarm   (run this before `brew uninstall paddock`)
    EOS
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/paddock version")
  end
end
