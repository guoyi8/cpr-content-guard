<script setup lang="ts">
defineProps<{ id: string; name?: string }>()
</script>

<template>
  <div class="key-identity">
    <b v-if="name">{{ name }}</b>
    <small v-if="name">{{ id }}</small>
    <template v-else>{{ id }}</template>
  </div>
</template>

<style scoped>
.key-identity {
  max-width: 34em;
  white-space: normal;
  overflow-wrap: anywhere;
}
small {
  display: block;
  font-size: 13px;
}
</style>
