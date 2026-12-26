(function() {
	'use strict';

	CardRegistry.register('PmaLoginHistory', {
		cardKey: 'PHPMYADMIN_LOGIN_HISTORY',
		fallbackId: 'sec-phpmyadmin-login-history',
		apiFallback: 'phpmyadmin_login_history',
		render: function(el, data) { renderPhpmyadminLoginHistory(el, data && data.phpmyadmin ? data.phpmyadmin : data); }
	});
})();
