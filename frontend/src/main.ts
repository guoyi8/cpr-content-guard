import { createApp } from 'vue'
import App from './App.vue'
import './styles.css'
function theme() {
  document.documentElement.style.colorScheme =
    window.codexProxyPlugin?.theme ?? 'light'
}
theme()
window.addEventListener('codex-proxy-themechange', theme)
createApp(App).mount('#app')
