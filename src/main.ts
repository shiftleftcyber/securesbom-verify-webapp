import { createApp } from 'vue'

import App from './App.vue'
import { initAnalytics } from './telemetry/ga'
import './styles/main.css'

initAnalytics()
createApp(App).mount('#app')
