</main>
<footer class="footer">
    <?= e(setting('app_name')) ?>
    <?php if (is_admin()): ?>
        · v<?= e(APP_VERSION) ?>
    <?php endif; ?>
</footer>
</body>
</html>
