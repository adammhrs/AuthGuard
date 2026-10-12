const express = require('express');
const router = express.Router();
const { login, passwordReset, getAccounts } = require('../controllers/authController');

router.post('/login', login);
router.post('/password-reset', passwordReset);
router.get('/accounts', getAccounts);

module.exports = router;
