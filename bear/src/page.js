var host = document.getElementById('scene');
if (host) {
  host.bear = mountBearScene(host, { src: 'assets/scene.webp', plate: 'assets/plate.webp', mode: 'full' });
}
