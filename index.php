<?php

// 启动 session 用于 CSRF Token 和用户状态管理
if (session_status() === PHP_SESSION_NONE) {
    session_start();
}

// v5.0: 处理 PHP 内置服务器的静态文件 (manifest.json, sw.js 等)
if (php_sapi_name() === 'cli-server') {
    $path = parse_url($_SERVER["REQUEST_URI"], PHP_URL_PATH);
    $ext = pathinfo($path, PATHINFO_EXTENSION);

    // 检查是否是 uploads 目录中的媒体文件
    if (strpos($path, '/_tmp/uploads/') === 0 && $ext !== '') {
        $file = __DIR__ . $path;
        if (is_file($file)) {
            // 设置正确的 Content-Type
            $mimes = [
                'png' => 'image/png',
                'jpg' => 'image/jpeg',
                'jpeg' => 'image/jpeg',
                'gif' => 'image/gif',
                'webp' => 'image/webp',
                'mp4' => 'video/mp4',
                'webm' => 'video/webm',
                'ogg' => 'video/ogg',
            ];
            if (isset($mimes[$ext])) {
                header("Content-Type: " . $mimes[$ext]);
            } else {
                header("Content-Type: application/octet-stream");
            }
            header("Cache-Control: public, max-age=31536000");
            readfile($file);
            exit;
        }
    }

    // 处理其他静态文件
    if ($ext !== '') {
        $file = __DIR__ . $path;
        if (is_file($file)) {
            // 设置正确的 Content-Type
            $mimes = [
                'json' => 'application/json',
                'js' => 'application/javascript',
                'css' => 'text/css',
                'svg' => 'image/svg+xml',
                'ico' => 'image/x-icon',
                'png' => 'image/png',
                'jpg' => 'image/jpeg',
                'jpeg' => 'image/jpeg',
                'gif' => 'image/gif',
                'webp' => 'image/webp',
                'mp4' => 'video/mp4',
                'webm' => 'video/webm',
                'ogg' => 'video/ogg',
            ];
            if (isset($mimes[$ext])) {
                header("Content-Type: " . $mimes[$ext]);
            }
            readfile($file);
            exit;
        }
    }
}

// 设置错误报告级别
error_reporting(E_ALL);
ini_set('display_errors', 0); // 不显示错误给用户
ini_set('log_errors', 1);
ini_set('error_log', __DIR__ . '/_tmp/error.log');

// 自定义错误处理函数
function customErrorHandler($errno, $errstr, $errfile, $errline)
{
    $timestamp = date('Y-m-d H:i:s');
    $errorMessage = "[$timestamp] Error: [$errno] $errstr in $errfile on line $errline\n";
    $errorMessage .= "Request URI: " . ($_SERVER['REQUEST_URI'] ?? 'N/A') . "\n";
    $errorMessage .= "Remote IP: " . ($_SERVER['REMOTE_ADDR'] ?? 'N/A') . "\n";
    $errorMessage .= "User Agent: " . ($_SERVER['HTTP_USER_AGENT'] ?? 'N/A') . "\n";
    $errorMessage .= "------------------------\n";

    error_log($errorMessage, 3, __DIR__ . '/_tmp/error.log');

    // 返回 false 以继续执行 PHP 内置错误处理
    return false;
}

// 设置自定义错误处理器
set_error_handler('customErrorHandler');

// 日志记录函数
function logMessage($message, $level = 'INFO')
{
    $timestamp = date('Y-m-d H:i:s');
    $logMessage = "[$timestamp] [$level] $message\n";
    $logMessage .= "Request URI: " . ($_SERVER['REQUEST_URI'] ?? 'N/A') . "\n";
    $logMessage .= "Remote IP: " . ($_SERVER['REMOTE_ADDR'] ?? 'N/A') . "\n";
    $logMessage .= "------------------------\n";

    error_log($logMessage, 3, __DIR__ . '/_tmp/error.log');
}

// 访问日志记录
function logAccess($noteName, $action)
{
    $timestamp = date('Y-m-d H:i:s');
    $logMessage = "[$timestamp] [ACCESS] Action: $action, Note: $noteName\n";
    $logMessage .= "Remote IP: " . ($_SERVER['REMOTE_ADDR'] ?? 'N/A') . "\n";
    $logMessage .= "User Agent: " . ($_SERVER['HTTP_USER_AGENT'] ?? 'N/A') . "\n";
    $logMessage .= "------------------------\n";

    error_log($logMessage, 3, __DIR__ . '/_tmp/access.log');
}

// 生成或获取 CSRF Token（防止跨站请求伪造攻击）
function generateCSRFToken()
{
    if (empty($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf_token'];
}

// 验证 CSRF Token
function verifyCSRFToken($token)
{
    return isset($_SESSION['csrf_token']) && hash_equals($_SESSION['csrf_token'], $token);
}

// 速率限制功能（防止滥用）
function checkRateLimit($maxRequests = 60, $timeWindow = 60)
{
    $currentTime = time();
    $clientIP = $_SERVER['REMOTE_ADDR'];

    // 使用 IP 地址作为键
    $rateLimitKey = 'rate_limit_' . md5($clientIP);

    if (!isset($_SESSION[$rateLimitKey])) {
        $_SESSION[$rateLimitKey] = [
            'count' => 1,
            'start_time' => $currentTime
        ];
        return true;
    }

    $rateLimitData = $_SESSION[$rateLimitKey];

    // 如果时间窗口已过期，重置计数
    if ($currentTime - $rateLimitData['start_time'] >= $timeWindow) {
        $_SESSION[$rateLimitKey] = [
            'count' => 1,
            'start_time' => $currentTime
        ];
        return true;
    }

    // 检查是否超过最大请求数
    if ($rateLimitData['count'] >= $maxRequests) {
        header('HTTP/1.1 429 Too Many Requests');
        header('Content-Type: application/json');
        echo json_encode(['error' => '请求过于频繁，请稍后再试。']);
        exit;
    }

    // 增加请求计数
    $_SESSION[$rateLimitKey]['count']++;
    return true;
}

// 应用速率限制（每分钟最多120次请求）
checkRateLimit(120, 60);

// 验证和过滤笔记内容（防止恶意内容）
function sanitizeNoteContent($content)
{
    // 检查内容长度
    if (empty($content)) {
        return '';
    }

    // 检查是否包含潜在的恶意模式（例如：PHP标签、JavaScript事件处理器等）
    $maliciousPatterns = [
        '/<\?php/i',
        '/<\?=/i',
        '/<\s*script\b/i',
        '/on\w+\s*=/i', // 例如：onclick=, onerror=
        '/javascript:/i',
        '/vbscript:/i',
        '/data:\s*text\/html/i',
    ];

    foreach ($maliciousPatterns as $pattern) {
        if (preg_match($pattern, $content)) {
            error_log('Potentially malicious content detected and blocked');
            return ''; // 拒绝包含恶意模式的内容
        }
    }

    // 允许纯文本内容
    return $content;
}

// 验证笔记名称（增强版）
function validateNoteName($name)
{
    if (empty($name)) {
        return false;
    }

    // 检查长度
    if (strlen($name) > 64) {
        return false;
    }

    // 检查字符：只允许字母、数字、下划线和连字符
    if (!preg_match('/^[a-zA-Z0-9_-]+$/', $name)) {
        return false;
    }

    // 检查是否是保留名称
    $reservedNames = ['api', 'admin', 'config', 'system', 'root', 'tmp'];
    if (in_array(strtolower($name), $reservedNames)) {
        return false;
    }

    return true;
}

/**
 * 元数据管理系统 (v3.0)
 */

// 获取元数据文件路径
function getMetaFilePath($note_file_path)
{
    return $note_file_path . '.meta';
}

// 获取版本历史目录
function getHistoryDir($note_file_path)
{
    $noteName = basename($note_file_path);
    $historyDir = dirname($note_file_path) . DIRECTORY_SEPARATOR . '.history' . DIRECTORY_SEPARATOR . $noteName;
    if (!is_dir($historyDir)) {
        mkdir($historyDir, 0755, true);
    }
    return $historyDir;
}

// 保存笔记版本 (v4.0)
function saveNoteVersion($note_file_path, $content)
{
    if (!is_file($note_file_path))
        return;

    $historyDir = getHistoryDir($note_file_path);
    $timestamp = time();
    $version_file = $historyDir . DIRECTORY_SEPARATOR . $timestamp . '.txt';

    // 只在内容变化时保存版本，或者内容不为空
    $old_content = file_get_contents($note_file_path);
    if ($old_content !== $content) {
        file_put_contents($version_file, $old_content);

        // 限制版本数量为 10 个
        $versions = glob($historyDir . DIRECTORY_SEPARATOR . '*.txt');
        if (count($versions) > 10) {
            array_multisort(array_map('filemtime', $versions), SORT_ASC, $versions);
            unlink($versions[0]);
        }
    }
}

// 搜索笔记 (v4.0)
function searchNotes($directory, $query)
{
    $results = [];
    $query = strtolower($query);
    $files = glob($directory . DIRECTORY_SEPARATOR . '*');

    foreach ($files as $file) {
        if (is_file($file) && !str_ends_with($file, '.meta') && !str_ends_with($file, '.log')) {
            $name = basename($file);
            if (empty($query) || strpos(strtolower($name), $query) !== false) {
                $results[] = [
                    'name' => $name,
                    'updated_at' => filemtime($file)
                ];
            }
        }
    }

    // 按时间排序
    usort($results, function ($a, $b) {
        return $b['updated_at'] - $a['updated_at'];
    });

    return array_slice($results, 0, 20); // 最多返回 20 个
}

// 保存元数据
function saveNoteMeta($note_file_path, $data)
{
    $meta_path = getMetaFilePath($note_file_path);
    $existing = getNoteMeta($note_file_path) ?: [];
    $new_data = array_merge($existing, $data);
    return file_put_contents($meta_path, json_encode($new_data));
}

// 获取元数据
function getNoteMeta($note_file_path)
{
    $meta_path = getMetaFilePath($note_file_path);
    if (is_file($meta_path)) {
        return json_decode(file_get_contents($meta_path), true);
    }
    return null;
}

// 检查并清理过期笔记
function cleanupExpiredNotes($directory)
{
    $files = glob($directory . DIRECTORY_SEPARATOR . '*.meta');
    $now = time();
    foreach ($files as $meta_file) {
        $meta = json_decode(file_get_contents($meta_file), true);
        if ($meta && isset($meta['expires_at']) && $meta['expires_at'] > 0 && $now > $meta['expires_at']) {
            $note_file = substr($meta_file, 0, -5); // 移除 .meta
            if (is_file($note_file)) {
                unlink($note_file);
                // 同时删除历史记录
                $historyDir = dirname($note_file) . DIRECTORY_SEPARATOR . '.history' . DIRECTORY_SEPARATOR . basename($note_file);
                if (is_dir($historyDir)) {
                    array_map('unlink', glob("$historyDir/*.*"));
                    rmdir($historyDir);
                }
            }
            unlink($meta_file);
            logMessage("Expired note deleted: " . basename($note_file), "CLEANUP");
        }
    }
}

// 验证密码
function verifyNotePassword($note_file_path, $password)
{
    $meta = getNoteMeta($note_file_path);
    if (!$meta || empty($meta['password_hash'])) {
        return true; // 无密码
    }
    return password_verify($password, $meta['password_hash']);
}

// 设置笔记保存的目录路径，建议使用绝对路径，并确保该路径位于文档根目录之外以提高安全性。
$notes_directory = __DIR__ . '/_tmp';

// 获取保存笔记的真实路径
$absolute_notes_directory = realpath($notes_directory);

// 验证保存路径是否有效且是一个目录
if (!$absolute_notes_directory || !is_dir($absolute_notes_directory)) {
    die('存储路径无效');
}

// v3.0: 随访问触发过期清理 (概率性触发以平衡性能)
if (rand(1, 100) === 1) {
    cleanupExpiredNotes($absolute_notes_directory);
}

// 禁用缓存，以确保每次访问都获取最新的笔记内容
header('Cache-Control: no-store');

// 添加安全头部
header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: SAMEORIGIN');
header('X-XSS-Protection: 1; mode=block');
header('Referrer-Policy: strict-origin-when-cross-origin');

// 内容安全策略（CSP）
header('Content-Security-Policy: default-src \'self\'; script-src \'self\' https://cdnjs.cloudflare.com https://cdn.jsdelivr.net \'unsafe-inline\'; style-src \'self\' \'unsafe-inline\' https://cdnjs.cloudflare.com https://fonts.googleapis.com; img-src \'self\' data: blob:; media-src \'self\' blob: data:; font-src \'self\' data: https://fonts.gstatic.com; connect-src \'self\';');

// 定义随机名称的字节长度（2 字节 => 4 位十六进制字符）
$random_bytes_length = 2; // 2 字节 = 4 位十六进制字符

// v5.0: SSE (Server-Sent Events) 功能 - 已禁用（PHP 内置服务器兼容性问题）
// if (isset($_GET['sse'])) {
//     header('Content-Type: text/event-stream');
//     header('Cache-Control: no-cache');
//     header('Connection: keep-alive');
//     header('X-Accel-Buffering: no'); // 禁用 Nginx 缓存
//
//     $note_id = $_GET['sse'];
//     $presence_file = $absolute_notes_directory . DIRECTORY_SEPARATOR . '.presence_' . basename($note_id);
//
//     // 更新当前用户活跃时间
//     $session_id = session_id();
//     $presence = is_file($presence_file) ? json_decode(file_get_contents($presence_file), true) : [];
//     $presence[$session_id] = time();
//
//     // 清理非活跃用户 (5秒内无响应)
//     foreach ($presence as $sid => $last_seen) {
//         if (time() - $last_seen > 5)
//             unset($presence[$sid]);
//     }
//     file_put_contents($presence_file, json_encode($presence));
//
//     echo "data: " . json_encode(['online' => count($presence)]) . "\n\n";
//     ob_flush();
//     flush();
//     exit;
// }

// API 处理逻辑
// 1. 新建随机地址文本，/?new&text=xxxx，返回新建文本的URL
if (isset($_GET['new']) && isset($_GET['text'])) {
    // 生成随机名称
    $random_note_name = bin2hex(random_bytes($random_bytes_length)); // 使用定义的字节长度
    $note_file_path = $absolute_notes_directory . DIRECTORY_SEPARATOR . $random_note_name;

    // 保存文本内容（添加内容验证）
    $note_content = sanitizeNoteContent($_GET['text']);
    if (strlen($note_content) > 1024 * 100) {
        logMessage('Content too large for new note: ' . $random_note_name, 'ERROR');
        die('内容过大');
    }
    if ($note_content === '' && $_GET['text'] !== '') {
        logMessage('Malicious content detected in new note: ' . $random_note_name, 'WARNING');
        die('内容包含恶意代码');
    }

    if (file_put_contents($note_file_path, $note_content) === false) {
        logMessage('Failed to create new note: ' . $random_note_name, 'ERROR');
        die('无法创建笔记');
    }

    logAccess($random_note_name, 'CREATE');

    // 返回新建文本的 URL
    header('Content-Type: application/json');
    echo json_encode([
        'url' => ((isset($_SERVER['HTTPS']) && $_SERVER['HTTPS'] === 'on') ? "https" : "http") . '://' . $_SERVER['HTTP_HOST'] . '/' . $random_note_name
    ]);
    exit;
}

// v4.0: 搜索接口
if (isset($_GET['search'])) {
    $query = $_GET['q'] ?? '';
    $results = searchNotes($absolute_notes_directory, $query);
    header('Content-Type: application/json');
    echo json_encode(['results' => $results]);
    exit;
}

// v4.0 Pro: 上传接口
if (isset($_GET['upload']) && $_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!isset($_FILES['file'])) {
        header('HTTP/1.1 400 Bad Request');
        echo json_encode(['error' => '未上传文件']);
        exit;
    }

    $file = $_FILES['file'];
    $allowed_images = ['image/jpeg', 'image/png', 'image/gif', 'image/webp'];
    $allowed_videos = ['video/mp4', 'video/webm', 'video/ogg'];

    if (!in_array($file['type'], array_merge($allowed_images, $allowed_videos))) {
        header('HTTP/1.1 400 Bad Request');
        echo json_encode(['error' => '不支持的文件类型']);
        exit;
    }

    $upload_dir = $absolute_notes_directory . DIRECTORY_SEPARATOR . 'uploads';
    if (!is_dir($upload_dir))
        mkdir($upload_dir, 0755, true);

    $extension = pathinfo($file['name'], PATHINFO_EXTENSION);
    $new_name = bin2hex(random_bytes(8)) . '.' . $extension;
    $target_path = $upload_dir . DIRECTORY_SEPARATOR . $new_name;

    if (move_uploaded_file($file['tmp_name'], $target_path)) {
        header('Content-Type: application/json');
        echo json_encode([
            'url' => '/_tmp/uploads/' . $new_name,
            'type' => str_starts_with($file['type'], 'image/') ? 'image' : 'video'
        ]);
    } else {
        header('HTTP/1.1 500 Internal Server Error');
        echo json_encode(['error' => '上传失败']);
    }
    exit;
}
$note_name = null;
if (isset($_GET['note'])) {
    // Apache .htaccess 重写: /note_name -> index.php?note=note_name
    $note_name = trim($_GET['note']);
} elseif (isset($_SERVER['REQUEST_URI'])) {
    // PHP 内置服务器路由器: /note_name -> index.php
    $request_uri = $_SERVER['REQUEST_URI'];
    // 移除查询字符串
    $path = parse_url($request_uri, PHP_URL_PATH);
    // 移除开头的斜杠
    $path = ltrim($path, '/');
    // 如果路径存在且不包含斜杠（不是子目录），则作为笔记名称
    if ($path && strpos($path, '/') === false && preg_match('/^[a-zA-Z0-9_-]+$/', $path)) {
        $note_name = $path;
    }
}

// API 处理逻辑
// 2. 新建或修改指定名称的笔记本，/name?text=xxxx，返回保存状态
if ($note_name && isset($_GET['text'])) {
    // 验证笔记名称的合法性（使用增强版验证函数）
    if (!validateNoteName($note_name)) {
        logMessage('Invalid note name attempted: ' . $note_name, 'WARNING');
        die('无效的笔记名称');
    }

    // 处理笔记文件路径
    $sanitized_note_name = basename($note_name);
    $note_file_path = $absolute_notes_directory . DIRECTORY_SEPARATOR . $sanitized_note_name;

    // 保存或更新文本内容（添加内容验证）
    $note_content = sanitizeNoteContent($_GET['text']);
    if (strlen($note_content) > 1024 * 100) {
        logMessage('Content too large for note: ' . $sanitized_note_name, 'ERROR');
        die('内容过大');
    }
    if ($note_content === '' && $_GET['text'] !== '') {
        logMessage('Malicious content detected in note: ' . $sanitized_note_name, 'WARNING');
        die('内容包含恶意代码');
    }

    // 写入文件
    if (file_put_contents($note_file_path, $note_content) === false) {
        logMessage('Failed to save note: ' . $sanitized_note_name, 'ERROR');
        die('无法保存笔记');
    }

    logAccess($sanitized_note_name, 'UPDATE');

    // 返回保存状态
    header('Content-Type: application/json');
    echo json_encode([
        'status' => 'success',
        'message' => '笔记保存成功。'
    ]);
    exit;
}

// 验证笔记名称的合法性（为空、长度超出限制或包含非法字符）
if (!$note_name || strlen($note_name) > 64 || !preg_match('/^[a-zA-Z0-9_-]+$/', $note_name)) {
    // 如果笔记名称不合法（为空或非法），生成一个随机名称并创建空笔记
    $random_note_name = bin2hex(random_bytes($random_bytes_length));
    $note_file_path = $absolute_notes_directory . DIRECTORY_SEPARATOR . $random_note_name;

    // 创建空笔记文件（避免重定向循环）
    if (!file_exists($note_file_path)) {
        file_put_contents($note_file_path, '');
    }

    // 只重定向一次，URL会变成 /random_name
    header("Location: /" . $random_note_name);
    exit;
}

// 使用basename函数确保笔记名称不包含路径信息，防止目录遍历攻击
$sanitized_note_name = basename($note_name);
$note_file_path = $absolute_notes_directory . DIRECTORY_SEPARATOR . $sanitized_note_name;

// 验证文件路径是否位于笔记保存目录下，防止恶意路径注入
if (strpos($note_file_path, $absolute_notes_directory) !== 0) {
    die('无效的笔记路径');
}

// API 处理逻辑
// 3. 获取笔记内容，/name?raw，返回文本内容
if (isset($_GET['raw'])) {
    if (is_file($note_file_path)) {
        // v3.0: 检查密码保护
        $meta = getNoteMeta($note_file_path);
        if ($meta && !empty($meta['password_hash'])) {
            $provided_password = $_SERVER['HTTP_X_NOTE_PASSWORD'] ?? ($_GET['password'] ?? '');
            if (!password_verify($provided_password, $meta['password_hash'])) {
                header('HTTP/1.1 401 Unauthorized');
                header('Content-Type: application/json');
                echo json_encode(['error' => '密码未提供或错误']);
                exit;
            }
        }

        logAccess($sanitized_note_name, 'READ_RAW');
        header('Content-Type: text/plain');
        readfile($note_file_path);
    } else {
        logMessage('Note not found (raw): ' . $sanitized_note_name, 'WARNING');
        header('HTTP/1.0 404 Not Found');
        echo '未找到笔记';
    }
    exit;
}

// 定义笔记的最大允许大小（100KB），防止上传大文件造成服务器压力
$MAX_NOTE_SIZE = 1024 * 100; // 100KB

// 处理POST请求，用户可以通过POST请求创建或更新笔记内容
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    // 验证 CSRF Token（防止跨站请求伪造攻击）
    $csrf_token = isset($_SERVER['HTTP_X_CSRF_TOKEN']) ? $_SERVER['HTTP_X_CSRF_TOKEN'] :
        (isset($_POST['csrf_token']) ? $_POST['csrf_token'] : null);

    if (!verifyCSRFToken($csrf_token)) {
        header('HTTP/1.1 403 Forbidden');
        header('Content-Type: application/json');
        echo json_encode(['error' => 'CSRF 令牌验证失败']);
        exit;
    }

    $raw_content = isset($_POST['text']) ? $_POST['text'] : file_get_contents("php://input");

    // 验证和过滤内容
    $note_content = sanitizeNoteContent($raw_content);

    // 检查内容大小是否超出限制
    if (strlen($note_content) > $MAX_NOTE_SIZE) {
        die('内容过大');
    }

    // 检查内容是否包含恶意模式
    if ($note_content === '' && $raw_content !== '') {
        die('内容包含恶意代码');
    }

    try {
        // 使用文件锁防止并发写入问题
        $file_handle = fopen($note_file_path, 'c');
        if (flock($file_handle, LOCK_EX)) {
            // 如果有内容，则写入文件；如果为空，则删除文件
            if (strlen($note_content)) {
                // v4.0: 保存旧版本
                saveNoteVersion($note_file_path, $note_content);

                if (file_put_contents($note_file_path, $note_content) === false) {
                    logMessage("Failed to save note to path: $note_file_path", 'ERROR');
                    error_log("Failed to save note to path: $note_file_path");
                    die('无法保存笔记');
                }

                // v3.0: 处理元数据更新
                $meta_data = [
                    'updated_at' => time(),
                    'last_ip' => $_SERVER['REMOTE_ADDR'],
                    'version_count' => count(glob(getHistoryDir($note_file_path) . DIRECTORY_SEPARATOR . '*.txt'))
                ];

                // 处理密码设置
                if (isset($_POST['password'])) {
                    if ($_POST['password'] === '') {
                        $meta_data['password_hash'] = null;
                        // 同时清除当前会话授权
                        unset($_SESSION['note_auth'][$sanitized_note_name]);
                    } else {
                        $meta_data['password_hash'] = password_hash($_POST['password'], PASSWORD_BCRYPT);
                        // 设为当前会话已授权
                        $_SESSION['note_auth'][$sanitized_note_name] = $_POST['password'];
                    }
                }

                // 处理有效期设置 (TTL in seconds)
                if (isset($_POST['expires_in']) && is_numeric($_POST['expires_in'])) {
                    $ttl = (int) $_POST['expires_in'];
                    $meta_data['expires_at'] = ($ttl > 0) ? (time() + $ttl) : 0;
                }

                // v5.0: 处理加密标志
                if (isset($_POST['is_encrypted'])) {
                    $meta_data['is_encrypted'] = $_POST['is_encrypted'] === 'true';
                }

                saveNoteMeta($note_file_path, $meta_data);
                logAccess($sanitized_note_name, 'SAVE_POST');
            } elseif (is_file($note_file_path) && !unlink($note_file_path)) {
                logMessage("Failed to delete the note at path: $note_file_path", 'ERROR');
                error_log("Failed to delete the note at path: $note_file_path");
                die('无法删除笔记');
            } else {
                // 如果删除了笔记，也要删除元数据
                $meta_path = getMetaFilePath($note_file_path);
                if (is_file($meta_path))
                    unlink($meta_path);
                logAccess($sanitized_note_name, 'DELETE_POST');
            }
            flock($file_handle, LOCK_UN);
        }
        fclose($file_handle);
    } catch (Exception $e) {
        logMessage('Exception: ' . $e->getMessage(), 'ERROR');
        error_log('Error: ' . $e->getMessage());
        die('An error occurred: ' . $e->getMessage());
    }
    exit;
}

// 检查是否请求原始笔记内容（通常通过curl或wget等命令行工具请求）
if (isset($_GET['raw']) || strpos($_SERVER['HTTP_USER_AGENT'], 'curl') === 0 || strpos($_SERVER['HTTP_USER_AGENT'], 'Wget') === 0) {
    if (is_file($note_file_path)) {
        header('Content-type: text/plain');
        readfile($note_file_path);
    } else {
        header('HTTP/1.0 404 Not Found');
    }
    exit;
}

// 判断笔记文件是否存在，以确定是否是新笔记
$is_new_note = !is_file($note_file_path);

// 读取现有笔记内容并转义特殊字符，防止XSS攻击
$note_content_raw = is_file($note_file_path) ? file_get_contents($note_file_path) : '';
$note_content_escaped = htmlspecialchars($note_content_raw, ENT_QUOTES, 'UTF-8');
$note_name_escaped = htmlspecialchars($sanitized_note_name, ENT_QUOTES, 'UTF-8');

// v3.0: 检查访问授权
$meta = getNoteMeta($note_file_path);
$is_password_protected = $meta && !empty($meta['password_hash']);
$is_encrypted = $meta && !empty($meta['is_encrypted']);
$is_authorized = true;

if ($is_password_protected) {
    $provided_password = $_SESSION['note_auth'][$sanitized_note_name] ?? '';
    if (!password_verify($provided_password, $meta['password_hash'])) {
        $is_authorized = false;
        // 如果提供了密码（通过 POST 验证），则尝试验证
        if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['auth_password'])) {
            if (password_verify($_POST['auth_password'], $meta['password_hash'])) {
                $_SESSION['note_auth'][$sanitized_note_name] = $_POST['auth_password'];
                $is_authorized = true;
            } else {
                $auth_error = "密码错误，请重试。";
            }
        }
    }
}
?>

<!DOCTYPE html>
<html>

<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title><?php echo $note_name_escaped; ?> - TextShare 尊享版</title>
    <link rel="icon" href="favicon.ico" sizes="any">
    <link rel="icon" href="favicon.svg" type="image/svg+xml">
    <!-- v5.0: Google Fonts -->
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link rel="manifest" href="manifest.json">
    <link
        href="https://fonts.googleapis.com/css2?family=Inter:wght@400;600;700&family=Outfit:wght@400;700&family=JetBrains+Mono&display=swap"
        rel="stylesheet">
    <script>
        if ('serviceWorker' in navigator) {
            window.addEventListener('load', () => {
                navigator.serviceWorker.register('/sw.js')
                    .then(reg => console.log('SW registred', reg))
                    .catch(err => console.log('SW failed', err));
            });
        }
    </script>
    <style>
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }

        :root {
            --primary-gradient: linear-gradient(135deg, #6366f1 0%, #a855f7 100%);
            --secondary-gradient: linear-gradient(135deg, #3b82f6 0%, #2dd4bf 100%);
            --accent-gradient: linear-gradient(135deg, #f43f5e 0%, #fb923c 100%);
            --glass-bg: rgba(255, 255, 255, 0.03);
            --glass-border: rgba(255, 255, 255, 0.1);
            --text-color: #f8fafc;
            --sidebar-width: 320px;
            --premium-blur: 30px;
        }

        body {
            font-family: 'Inter', 'Outfit', -apple-system, BlinkMacSystemFont, sans-serif;
            min-height: 100vh;
            background: #020617;
            background-color: #020617;
            background-image:
                radial-gradient(at 0% 0%, hsla(253, 16%, 7%, 1) 0, transparent 50%),
                radial-gradient(at 50% 0%, hsla(225, 39%, 30%, 1) 0, transparent 50%),
                radial-gradient(at 100% 0%, hsla(339, 49%, 30%, 1) 0, transparent 50%);
            background-attachment: fixed;
            overflow: hidden;
            color: var(--text-color);
            line-height: 1.5;
        }

        /* v5.0: Pulse dot for online status */
        .pulse-dot {
            width: 8px;
            height: 8px;
            background-color: #10b981;
            border-radius: 50%;
            display: inline-block;
            box-shadow: 0 0 0 rgba(16, 185, 129, 0.4);
            animation: pulse-ring 2s infinite;
        }

        @keyframes pulse-ring {
            0% {
                box-shadow: 0 0 0 0 rgba(16, 185, 129, 0.7);
            }

            70% {
                box-shadow: 0 0 0 10px rgba(16, 185, 129, 0);
            }

            100% {
                box-shadow: 0 0 0 0 rgba(16, 185, 129, 0);
            }
        }

        /* 动态流动聚光灯 (Mesh Gradient blobs) */
        .blob {
            position: absolute;
            width: 500px;
            height: 500px;
            background: var(--primary-gradient);
            filter: blur(80px);
            border-radius: 50%;
            z-index: -1;
            opacity: 0.1;
            animation: fluid 25s infinite alternate ease-in-out;
        }

        .blob-1 {
            top: -100px;
            left: -100px;
            background: var(--primary-gradient);
        }

        .blob-2 {
            bottom: -100px;
            right: -100px;
            background: var(--secondary-gradient);
            animation-delay: -5s;
        }

        .blob-3 {
            top: 40%;
            left: 30%;
            background: var(--accent-gradient);
            animation-duration: 30s;
        }

        @keyframes fluid {
            0% {
                transform: translate(0, 0) scale(1);
            }

            33% {
                transform: translate(30vw, 20vh) scale(1.2);
            }

            66% {
                transform: translate(-10vw, 40vh) scale(0.9);
            }

            100% {
                transform: translate(10vw, -10vh) scale(1.1);
            }
        }

        /* 玻璃态主容器 */
        .app-shell {
            display: flex;
            height: 100vh;
            padding: 24px;
            gap: 24px;
            position: relative;
            z-index: 1;
        }

        .main-container {
            flex: 1;
            display: flex;
            flex-direction: column;
            background: rgba(255, 255, 255, 0.05);
            backdrop-filter: blur(var(--premium-blur));
            -webkit-backdrop-filter: blur(var(--premium-blur));
            border-radius: 24px;
            border: 1px solid var(--glass-border);
            box-shadow: 0 12px 48px 0 rgba(0, 0, 0, 0.4);
            overflow: hidden;
            transition: transform 0.3s ease, box-shadow 0.3s ease;
        }

        /* 侧边栏/设置面板 */
        .sidebar {
            width: var(--sidebar-width);
            background: rgba(15, 23, 42, 0.4);
            backdrop-filter: blur(16px) saturate(180%);
            -webkit-backdrop-filter: blur(16px) saturate(180%);
            border-radius: 20px;
            border: 1px solid var(--glass-border);
            padding: 30px;
            display: flex;
            flex-direction: column;
            gap: 20px;
            transform: translateX(0);
            transition: all 0.5s cubic-bezier(0.4, 0, 0.2, 1);
            box-shadow: 0 10px 40px rgba(0, 0, 0, 0.4);
        }

        .sidebar.collapsed {
            width: 0;
            padding: 0;
            margin-right: -24px;
            opacity: 0;
            pointer-events: none;
            transform: translateX(50px);
        }

        .sidebar-header {
            font-size: 20px;
            font-weight: 700;
            margin-bottom: 10px;
            display: flex;
            align-items: center;
            gap: 10px;
        }

        /* 设置项样式 */
        .setting-group {
            display: flex;
            flex-direction: column;
            gap: 12px;
        }

        .setting-label {
            font-size: 14px;
            font-weight: 500;
            opacity: 0.8;
        }

        .setting-input {
            background: rgba(255, 255, 255, 0.05);
            border: 1px solid var(--glass-border);
            border-radius: 12px;
            padding: 12px;
            color: #fff;
            outline: none;
            transition: all 0.3s;
        }

        .setting-input:focus {
            background: rgba(255, 255, 255, 0.1);
            border-color: #667eea;
        }

        .setting-select {
            appearance: none;
            background: rgba(255, 255, 255, 0.05);
            border: 1px solid var(--glass-border);
            border-radius: 12px;
            padding: 12px;
            color: #fff;
            cursor: pointer;
        }

        .setting-select option {
            background: #1e293b;
            color: #fff;
        }

        /* 编辑器区域 */
        #content,
        #readonly-content,
        #markdown-preview {
            flex: 1;
            background: transparent;
            border: none;
            padding: 40px;
            color: #e2e8f0;
            font-family: 'JetBrains Mono', monospace;
            font-size: 16px;
            line-height: 1.8;
            outline: none;
            overflow-y: auto;
        }

        #content::placeholder {
            color: rgba(255, 255, 255, 0.3);
        }

        /* 顶部工具栏 */
        .toolbar {
            padding: 20px 40px;
            background: rgba(255, 255, 255, 0.02);
            border-bottom: 1px solid var(--glass-border);
            display: flex;
            justify-content: space-between;
            align-items: center;
        }

        .tool-buttons {
            display: flex;
            gap: 12px;
        }

        .btn {
            padding: 10px 20px;
            border-radius: 12px;
            border: none;
            cursor: pointer;
            font-weight: 600;
            font-size: 14px;
            transition: all 0.3s;
            display: flex;
            align-items: center;
            gap: 8px;
            color: #fff;
        }

        .btn-primary {
            background: var(--primary-gradient);
        }

        .btn-secondary {
            background: rgba(255, 255, 255, 0.1);
            border: 1px solid var(--glass-border);
        }

        .btn-success {
            background: var(--success-gradient);
        }

        .btn:hover {
            transform: translateY(-2px);
            filter: brightness(1.1);
        }

        .btn:active {
            transform: translateY(0);
        }

        /* 响应式适配 */
        @media (max-width: 1024px) {
            .sidebar {
                position: fixed;
                right: 24px;
                top: 80px;
                z-index: 100;
                height: calc(100vh - 104px);
            }
        }

        .button-container button::before {
            content: '';
            position: absolute;
            top: 0;
            left: -100%;
            width: 100%;
            height: 100%;
            background: linear-gradient(90deg, transparent, rgba(255, 255, 255, 0.3), transparent);
            transition: left 0.5s ease;
        }

        .button-container button:hover {
            transform: translateY(-2px);
            box-shadow: 0 6px 20px rgba(102, 126, 234, 0.5);
        }

        .button-container button:hover::before {
            left: 100%;
        }

        .button-container button:active {
            transform: translateY(0);
            box-shadow: 0 2px 10px rgba(102, 126, 234, 0.3);
        }

        .button-container button:disabled {
            opacity: 0.6;
            cursor: not-allowed;
            transform: none;
        }

        /* 成功提示 */
        .copy-success {
            position: fixed;
            bottom: 120px;
            left: 50%;
            transform: translateX(-50%) translateY(20px);
            background: linear-gradient(135deg, #11998e 0%, #38ef7d 100%);
            color: #fff;
            padding: 14px 28px;
            border-radius: 12px;
            display: none;
            z-index: 1000;
            font-weight: 600;
            box-shadow: 0 6px 20px rgba(17, 153, 142, 0.4);
            animation: slideUp 0.3s ease;
        }

        @keyframes slideUp {
            from {
                opacity: 0;
                transform: translateX(-50%) translateY(20px);
            }

            to {
                opacity: 1;
                transform: translateX(-50%) translateY(0);
            }
        }

        /* 保存状态提示 */
        .save-status {
            position: fixed;
            bottom: 20px;
            right: 20px;
            padding: 10px 20px;
            border-radius: 10px;
            font-size: 14px;
            font-weight: 600;
            z-index: 999;
            transition: all 0.3s ease;
            display: none;
        }

        .save-status.saving {
            background: linear-gradient(135deg, #f093fb 0%, #f5576c 100%);
            color: #fff;
            box-shadow: 0 4px 15px rgba(245, 87, 108, 0.4);
            animation: pulse 1.5s ease-in-out infinite;
        }

        .save-status.saved {
            background: linear-gradient(135deg, #11998e 0%, #38ef7d 100%);
            color: #fff;
            box-shadow: 0 4px 15px rgba(17, 153, 142, 0.4);
        }

        .save-status.error {
            background: linear-gradient(135deg, #eb3349 0%, #f45c43 100%);
            color: #fff;
            box-shadow: 0 4px 15px rgba(235, 51, 73, 0.4);
        }

        @keyframes pulse {

            0%,
            100% {
                opacity: 1;
            }

            50% {
                opacity: 0.6;
            }
        }

        /* 二维码容器 */
        #qr-code-container {
            margin-top: 10px;
            display: flex;
            justify-content: center;
            align-items: center;
            background: rgba(255, 255, 255, 0.95);
            padding: 15px;
            border-radius: 15px;
            box-shadow: 0 4px 15px rgba(0, 0, 0, 0.1);
            transition: transform 0.3s ease;
        }

        #qr-code-container:hover {
            transform: scale(1.05);
        }

        #qr-code-container img {
            border-radius: 8px;
        }

        /* 响应式布局 */
        @media (min-width: 768px) {
            .container {
                flex-direction: row;
            }

            .content-area {
                flex: 1;
                margin-right: 20px;
            }

            .button-container {
                flex-direction: column;
                align-self: flex-start;
                min-width: 220px;
            }
        }

        /* 暗黑模式 */
        @media (prefers-color-scheme: dark) {
            body {
                background: linear-gradient(135deg, #1a1a2e 0%, #16213e 100%);
            }

            .container {
                background: rgba(20, 20, 35, 0.6);
                border-color: rgba(255, 255, 255, 0.1);
            }

            #content {
                background: rgba(30, 30, 50, 0.95);
                color: #e0e0e0;
                box-shadow: inset 0 2px 10px rgba(0, 0, 0, 0.3);
            }

            #content:focus {
                background: rgba(40, 40, 65, 0.98);
            }

            #readonly-content {
                background: rgba(25, 25, 40, 0.95);
                color: #e0e0e0;
            }

            #markdown-preview {
                background: rgba(30, 30, 50, 0.95);
                color: #e0e0e0;
            }

            #markdown-preview h1,
            #markdown-preview h2 {
                border-bottom-color: #667eea;
            }

            #markdown-preview code {
                background: rgba(102, 126, 234, 0.2);
            }

            #markdown-preview a {
                color: #667eea;
            }

            #markdown-preview a:hover {
                color: #764ba2;
            }

            #markdown-preview strong {
                color: #764ba2;
            }

            #qr-code-container {
                background: rgba(30, 30, 50, 0.95);
            }
        }

        /* 移动端优化 */
        @media (max-width: 767px) {
            .container {
                flex-direction: column;
                top: 10px;
                right: 10px;
                bottom: 10px;
                left: 10px;
                padding: 15px;
                gap: 15px;
            }

            .content-area {
                margin-right: 0;
            }

            .button-container {
                flex-direction: row;
                flex-wrap: wrap;
                min-width: auto;
                gap: 10px;
            }

            .button-container button {
                flex: 1;
                min-width: 120px;
                padding: 12px 16px;
                font-size: 14px;
            }

            #qr-code-container {
                display: none;
            }
        }

        /* 打印模式 */
        @media print {
            .container {
                display: none;
            }

            .printable {
                display: block;
                white-space: pre-wrap;
                word-break: break-word;
                padding: 20px;
                font-family: monospace;
            }
        }

        /* 悬浮工具栏 (v4.0) */
        .floating-toolbar {
            position: absolute;
            top: 20px;
            left: 50%;
            transform: translateX(-50%);
            background: rgba(30, 41, 59, 0.8);
            backdrop-filter: blur(10px);
            padding: 8px 16px;
            border-radius: 12px;
            border: 1px solid var(--glass-border);
            display: flex;
            gap: 10px;
            z-index: 10;
            box-shadow: 0 4px 20px rgba(0, 0, 0, 0.3);
            opacity: 0;
            visibility: hidden;
            transition: all 0.3s ease;
        }

        .floating-toolbar.active {
            opacity: 1;
            visibility: visible;
            top: 30px;
        }

        .toolbar-btn {
            background: transparent;
            border: none;
            color: #fff;
            padding: 6px;
            cursor: pointer;
            border-radius: 6px;
            transition: 0.2s;
            font-size: 14px;
        }

        .toolbar-btn:hover {
            background: rgba(255, 255, 255, 0.1);
        }

        /* 搜索和近期列表列表 (v4.0) */
        .scroll-list {
            flex: 1;
            overflow-y: auto;
            margin-top: 10px;
            display: flex;
            flex-direction: column;
            gap: 8px;
            padding-right: 5px;
        }

        .list-item {
            background: rgba(255, 255, 255, 0.03);
            border: 1px solid transparent;
            border-radius: 10px;
            padding: 10px 14px;
            cursor: pointer;
            transition: 0.3s;
            text-decoration: none;
            color: inherit;
        }

        .list-item:hover {
            background: rgba(255, 255, 255, 0.07);
            border-color: var(--glass-border);
            transform: translateX(5px);
        }

        .list-item-title {
            font-weight: 600;
            font-size: 14px;
            margin-bottom: 2px;
        }

        .list-item-meta {
            font-size: 11px;
            opacity: 0.5;
        }

        /* 动画提示 (Toast system v4.0) */
        .toast-container {
            position: fixed;
            top: 30px;
            right: 30px;
            display: flex;
            flex-direction: column;
            gap: 10px;
            z-index: 2000;
        }

        .toast {
            background: rgba(30, 41, 59, 0.9);
            backdrop-filter: blur(10px);
            color: #fff;
            padding: 12px 24px;
            border-radius: 10px;
            border-left: 4px solid #6366f1;
            box-shadow: 0 10px 25px rgba(0, 0, 0, 0.2);
            animation: toastIn 0.3s ease-out forwards;
            font-size: 14px;
            display: flex;
            align-items: center;
            gap: 10px;
        }

        @keyframes toastIn {
            from {
                transform: translateX(100%);
                opacity: 0;
            }

            to {
                transform: translateX(0);
                opacity: 1;
            }
        }

        /* 滚动条美化 */
        ::-webkit-scrollbar {
            width: 6px;
        }

        ::-webkit-scrollbar-track {
            background: transparent;
        }

        ::-webkit-scrollbar-thumb {
            background: rgba(255, 255, 255, 0.1);
            border-radius: 10px;
        }

        ::-webkit-scrollbar-thumb:hover {
            background: rgba(255, 255, 255, 0.2);
        }
    </style>
</head>

<body>
    <div class="blob blob-1"></div>
    <div class="blob blob-2"></div>
    <div class="blob blob-3"></div>
    <div class="app-shell">
        <?php if (!$is_authorized): ?>
            <!-- 密码验证界面 -->
            <div class="main-container"
                style="max-width: 500px; margin: auto; height: auto; padding: 40px; text-align: center;">
                <h2 style="margin-bottom: 20px;">此笔记受密码保护</h2>
                <form method="POST">
                    <input type="password" name="auth_password" class="setting-input" placeholder="输入访问密码"
                        style="width: 100%; margin-bottom: 20px;" autofocus>
                    <?php if (isset($auth_error)): ?>
                        <p style="color: #ff4d4d; font-size: 14px; margin-bottom: 20px;">
                            <?php echo $auth_error; ?>
                        </p>
                    <?php endif; ?>
                    <button type="submit" class="btn btn-primary" style="width: 100%;">验证并进入</button>
                </form>
            </div>
        <?php else: ?>
            <!-- 主应用界面 -->
            <main class="main-container">
                <header class="toolbar">
                    <div class="note-info">
                        <span id="note-name-display"
                            style="font-weight: 700; font-size: 18px;"><?php echo $note_name_escaped; ?></span>
                        <span id="save-status-indicator"
                            style="margin-left: 15px; font-size: 13px; opacity: 0.6;">已就绪</span>
                    </div>
                    <div class="tool-buttons">
                        <button id="show-shortcuts" class="btn btn-secondary" title="快捷键帮助">?</button>
                        <button id="toggle-sidebar" class="btn btn-secondary" data-i18n="config">设置</button>
                        <button id="toggle-fullscreen" class="btn btn-secondary" data-i18n="fullscreen">全屏</button>
                        <button id="toggle-markdown" class="btn btn-secondary">Markdown</button>
                        <button id="toggle-mode" class="btn btn-primary" data-i18n="edit">编辑</button>
                        <!-- <button id="toggle-lang" class="btn btn-secondary" style="min-width: 45px;">EN</button> -->
                    </div>
                </header>

                <div style="flex: 1; display: flex; flex-direction: column; position: relative;">
                    <!-- v4.0: 增强型工具栏 -->
                    <div id="float-toolbar" class="floating-toolbar">
                        <button class="toolbar-btn" data-tag="**" title="加粗"><b>粗</b></button>
                        <button class="toolbar-btn" data-tag="*" title="斜体"><i>斜</i></button>
                        <button class="toolbar-btn" data-tag="### " title="标题">题</button>
                        <button class="toolbar-btn" data-tag="> " title="引用">引</button>
                        <button class="toolbar-btn" data-tag="`" title="代码">码</button>
                        <button class="toolbar-btn" data-tag="---" title="分割线">线</button>
                    </div>

                    <textarea id="content" style="display: none;"
                        placeholder="在此输入内容...支持智能 Markdown 解析"><?php echo $note_content_escaped; ?></textarea>
                    <div id="markdown-preview" style="display: none;"></div>
                    <pre id="readonly-content" style="display: none;"><?php echo $note_content_escaped; ?></pre>

                    <div id="word-count"
                        style="position: absolute; bottom: 20px; right: 40px; font-size: 12px; opacity: 0.5;">0 字 | 0 字符
                    </div>
                </div>

                <footer
                    style="padding: 15px 40px; background: rgba(0,0,0,0.1); display: flex; gap: 20px; align-items: center;">
                    <button id="copy-button" class="btn btn-secondary" style="padding: 8px 15px;"
                        data-i18n="copy">复制内容</button>
                    <button id="copy-link-button" class="btn btn-secondary" style="padding: 8px 15px;"
                        data-i18n="share">分享链接</button>
                    <button id="export-txt" class="btn btn-secondary" style="padding: 8px 15px;" data-i18n="export">下载
                        TXT</button>
                    <div
                        style="margin-left: auto; display: flex; align-items: center; gap: 8px; font-size: 13px; opacity: 0.7;">
                        <span class="pulse-dot"></span>
                        <span style="display:none;" id="online-count">1</span> <span data-i18n="viewing">人正在查阅</span>
                    </div>
                </footer>
            </main>

            <aside class="sidebar" id="config-sidebar">
                <div class="sidebar-header">
                    <span class="icon">⚙️</span> 笔记设置
                </div>

                <div class="setting-group">
                    <label class="setting-label" data-i18n="password">访问密码</label>
                    <input type="password" id="note-password" class="setting-input" placeholder="设置访问密码">
                </div>

                <div class="setting-group">
                    <label class="setting-label" style="display: flex; justify-content: space-between;">
                        <span data-i18n="encryption">端到端加密</span>
                        <input type="checkbox" id="enable-encryption" <?php echo $is_encrypted ? 'checked' : ''; ?>>
                    </label>
                    <p style="font-size: 11px; opacity: 0.5;">开启后内容将在浏览器加密后存储 (AES-256)。</p>
                </div>

                <div class="setting-group">
                    <label class="setting-label">有效期</label>
                    <select id="expires-in" class="setting-select">
                        <option value="0">永久保留</option>
                        <option value="3600">1 小时</option>
                        <option value="86400">24 小时</option>
                        <option value="604800">7 天</option>
                        <option value="2592000">30 天</option>
                    </select>
                </div>

                <div class="setting-group" style="padding-top: 10px; border-top: 1px solid var(--glass-border);">
                    <label class="setting-label">快速搜索</label>
                    <input type="text" id="search-input" class="setting-input" placeholder="输入笔记名称...">
                    <div id="search-results" class="scroll-list" style="max-height: 120px; display: none;"></div>
                </div>

                <div class="setting-group">
                    <label class="setting-label">近期访问</label>
                    <div id="recent-notes" class="scroll-list" style="max-height: 150px;"></div>
                </div>

                <div class="setting-group">
                    <div style="display: flex; justify-content: center; margin-top: 5px;">
                        <div id="qr-code-container"
                            style="background: #fff; padding: 10px; border-radius: 12px; display: inline-block;"></div>
                    </div>
                </div>

                <div style="margin-top: auto;">
                    <p style="font-size: 12px; opacity: 0.5; text-align: center;">TextShare v5.0 旗舰版</p>
                </div>
            </aside>
        </div>

        <div id="toast-container" class="toast-container"></div>

        <pre class="printable"></pre>
        <div id="copy-success" class="copy-success">内容已复制</div>
        <div id="save-status" class="save-status"></div>
        <script src="https://cdnjs.cloudflare.com/ajax/libs/qrcodejs/1.0.0/qrcode.min.js"></script>
        <script src="https://cdn.jsdelivr.net/npm/marked/marked.min.js"></script>
        <link rel="stylesheet"
            href="https://cdnjs.cloudflare.com/ajax/libs/highlight.js/11.9.0/styles/atom-one-dark.min.css">
        <script src="https://cdnjs.cloudflare.com/ajax/libs/highlight.js/11.9.0/highlight.min.js"></script>
        <!-- v5.0: GSAP & Crypto-JS -->
        <script src="https://cdnjs.cloudflare.com/ajax/libs/gsap/3.12.5/gsap.min.js"></script>
        <script src="https://cdnjs.cloudflare.com/ajax/libs/crypto-js/4.2.0/crypto-js.min.js"></script>
        <script>
            document.addEventListener('DOMContentLoaded', function () {
                // v5.0: 语言包
                const i18n = {
                    cn: {
                        ready: "已就绪", config: "设置", fullscreen: "全屏", edit: "编辑", lock: "锁定",
                        copy: "复制内容", share: "分享链接", export: "下载 TXT", viewing: "人正在查阅",
                        password: "访问密码", encryption: "端到端加密", syncing: "⚡ 同步中...",
                        synced: "已云端同步", sync_failed: "同步失败", encrypt_hint: "输入解密密码"
                    },
                    en: {
                        ready: "Ready", config: "Settings", fullscreen: "Fullscreen", edit: "Edit", lock: "Lock",
                        copy: "Copy Content", share: "Share Link", export: "Export TXT", viewing: "users viewing",
                        password: "Access Password", encryption: "E2E Encryption", syncing: "⚡ Syncing...",
                        synced: "Cloud Synced", sync_failed: "Sync Failed", encrypt_hint: "Enter encryption password"
                    }
                };
                let currentLang = 'cn'; // 强制默认中文

                const textarea = document.getElementById('content');
                const readonlyContent = document.getElementById('readonly-content');
                const markdownPreview = document.getElementById('markdown-preview');
                const toggleButton = document.getElementById('toggle-mode');
                const markdownButton = document.getElementById('toggle-markdown');
                const fullscreenButton = document.getElementById('toggle-fullscreen');
                const copyButton = document.getElementById('copy-button');
                const copyLinkButton = document.getElementById('copy-link-button');
                const qrCodeContainer = document.getElementById('qr-code-container');
                const sidebar = document.getElementById('config-sidebar');
                const toggleSidebar = document.getElementById('toggle-sidebar');
                const notePassword = document.getElementById('note-password');
                const expiresIn = document.getElementById('expires-in');
                const saveStatusIndicator = document.getElementById('save-status-indicator');
                const exportTxt = document.getElementById('export-txt');
                const toastContainer = document.getElementById('toast-container');
                const floatToolbar = document.getElementById('float-toolbar');
                const searchInput = document.getElementById('search-input');
                const searchResults = document.getElementById('search-results');
                const recentNotesList = document.getElementById('recent-notes');
                const toggleLangBtn = document.getElementById('toggle-lang');
                const encryptToggle = document.getElementById('enable-encryption');

                // v4.0: 状态变量
                let isMarkdownEnabled = false;
                let isEditMode = <?php echo $is_new_note ? 'true' : 'false'; ?>;
                const noteName = '<?php echo $note_name_escaped; ?>';
                const csrfToken = '<?php echo generateCSRFToken(); ?>';
                let isEncrypted = <?php echo $is_encrypted ? 'true' : 'false'; ?>;

                // v5.0: Enhanced Toast with GSAP
                function showToast(message, type = 'primary') {
                    const toast = document.createElement('div');
                    toast.className = `toast toast-${type}`;
                    toast.innerHTML = `<span>${message}</span>`;
                    toastContainer.appendChild(toast);

                    gsap.fromTo(toast,
                        { x: 100, opacity: 0 },
                        { x: 0, opacity: 1, duration: 0.5, ease: "back.out(1.7)" }
                    );

                    setTimeout(() => {
                        gsap.to(toast, {
                            x: 100,
                            opacity: 0,
                            duration: 0.3,
                            onComplete: () => toast.remove()
                        });
                    }, 3000);
                }
                // --- v5.0: GSAP 动画 ---
                gsap.from(".main-container", { opacity: 0, y: 30, duration: 1, ease: "power4.out" });
                gsap.from(".sidebar", { opacity: 0, x: 50, duration: 1, delay: 0.3, ease: "power4.out" });

                // --- v5.0: 语言切换逻辑 ---
                function updateLanguage() {
                    document.querySelectorAll('[data-i18n]').forEach(el => {
                        const key = el.dataset.i18n;
                        if (i18n[currentLang][key]) {
                            el.textContent = i18n[currentLang][key];
                        }
                    });
                    // toggleLangBtn.textContent = currentLang === 'cn' ? 'EN' : '中';
                    localStorage.setItem('lang', currentLang);
                }
                /*
                // toggleLangBtn.addEventListener('click', () => {
                    currentLang = currentLang === 'cn' ? 'en' : 'cn';
                    updateLanguage();
                    showToast(currentLang === 'cn' ? "已切换至中文" : "Switched to English");
                });
                */
                updateLanguage();

                // --- v5.0: 加密逻辑 ---
                function encrypt(text, password) {
                    if (!password) return text;
                    return CryptoJS.AES.encrypt(text, password).toString();
                }
                function decrypt(ciphertext, password) {
                    if (!password) return ciphertext;
                    try {
                        const bytes = CryptoJS.AES.decrypt(ciphertext, password);
                        return bytes.toString(CryptoJS.enc.Utf8);
                    } catch (e) { return null; }
                }

                if (isEncrypted) {
                    // 如果加密，尝试解密显示
                    const raw = textarea.value;
                    textarea.value = "CONTENT_ENCRYPTED";
                    readonlyContent.textContent = "🔒 内容已加密，请输入密码解锁。";

                    const checkDecrypt = () => {
                        const pass = notePassword.value;
                        if (!pass) return;
                        const dec = decrypt(raw, pass);
                        if (dec) {
                            textarea.value = dec;
                            readonlyContent.textContent = dec;
                            initUI();
                            showToast("解密成功", "success");
                            notePassword.removeEventListener('input', checkDecrypt);
                        }
                    };
                    notePassword.addEventListener('input', checkDecrypt);
                }

                // --- v5.0: SSE 实时人数 - 已禁用（PHP 内置服务器兼容性问题）---
                // const sse = new EventSource(`/?sse=${noteName}`);
                // sse.onmessage = (e) => {
                //     const data = JSON.parse(e.data);
                //     document.getElementById('online-count').textContent = data.online;
                // };

                // --- 核心功能: Markdown 配置 ---
                marked.setOptions({
                    breaks: true,
                    gfm: true,
                    tables: true,
                    html: true, // v4.0 Pro: 启用 HTML 渲染
                    highlight: function (code, lang) {
                        const language = hljs.getLanguage(lang) ? lang : 'plaintext';
                        return hljs.highlight(code, { language }).value;
                    },
                    langPrefix: 'hljs language-'
                });

                // v4.0 Pro: 自定义渲染器以支持视频 URL
                const renderer = new marked.Renderer();
                const originalLink = renderer.link.bind(renderer);
                renderer.link = (href, title, text) => {
                    // 处理视频链接
                    if (href.match(/\.(mp4|webm|ogg)$/i)) {
                        return `<video src="${href}" controls style="max-width:100%; border-radius:12px; margin: 10px 0; box-shadow: 0 4px 12px rgba(0,0,0,0.1);"></video>`;
                    }
                    // 处理图片链接（当文本和 URL 相同时，渲染为图片）
                    if (href.match(/\.(jpg|jpeg|png|gif|webp)$/i) && text === href) {
                        const altText = String(title || href || '图片');
                        return `<img src="${href}" alt="${altText}" title="${altText}" style="max-width:100%; border-radius:12px; margin: 10px 0; box-shadow: 0 4px 12px rgba(0,0,0,0.1);" onerror="this.onerror=null; this.style.display='none'; console.error('图片加载失败:', this.src);">`;
                    }
                    return originalLink(href, title, text);
                };
                renderer.image = (href, title, text) => {
                    // 处理 markdown 图片语法 ![alt](url)
                    const altText = String(text || title || href || '图片');
                    return `<img src="${href}" alt="${altText}" title="${altText}" style="max-width:100%; border-radius:12px; margin: 10px 0; box-shadow: 0 4px 12px rgba(0,0,0,0.1);" onerror="this.onerror=null; this.style.display='none'; console.error('图片加载失败:', this.src);">`;
                };
                marked.setOptions({ renderer });

                function updateMarkdownPreview() {
                    markdownPreview.innerHTML = marked.parse(textarea.value);
                }

                // --- 核心功能: 模式切换 ---
                function initUI() {
                    // v4.0 Pro: 始终确保内容一致
                    readonlyContent.textContent = textarea.value;

                    if (isEditMode) {
                        textarea.style.display = 'block';
                        toggleButton.textContent = '锁定';
                        toggleButton.classList.replace('btn-primary', 'btn-success');
                        textarea.focus();
                    } else {
                        if (isMarkdownEnabled) {
                            updateMarkdownPreview();
                            markdownPreview.style.display = 'block';
                        } else {
                            readonlyContent.style.display = 'block';
                        }
                        toggleButton.textContent = '编辑';
                        toggleButton.classList.replace('btn-success', 'btn-primary');
                    }
                    updateWordCount();
                }

                toggleButton.addEventListener('click', () => {
                    isEditMode = !isEditMode;
                    textarea.style.display = 'none';
                    markdownPreview.style.display = 'none';
                    readonlyContent.style.display = 'none';
                    initUI();
                    showToast(isEditMode ? '编辑模式已锁定' : '查看模式', 'primary');
                });

                markdownButton.addEventListener('click', function () {
                    isMarkdownEnabled = !isMarkdownEnabled;
                    this.classList.toggle('btn-primary');
                    this.classList.toggle('btn-secondary');
                    if (!isEditMode) {
                        textarea.style.display = 'none';
                        markdownPreview.style.display = isMarkdownEnabled ? 'block' : 'none';
                        readonlyContent.style.display = isMarkdownEnabled ? 'none' : 'block';
                        if (isMarkdownEnabled) updateMarkdownPreview();
                    }
                    showToast(isMarkdownEnabled ? 'Markdown 已启用' : 'Markdown 已关闭');
                });

                // --- v4.0: 悬浮工具栏逻辑 ---
                textarea.addEventListener('mouseup', handleTextSelection);
                textarea.addEventListener('keyup', handleTextSelection);

                function handleTextSelection() {
                    const selectedText = textarea.value.substring(textarea.selectionStart, textarea.selectionEnd);
                    if (selectedText.length > 0 && isEditMode) {
                        floatToolbar.classList.add('active');
                    } else {
                        floatToolbar.classList.remove('active');
                    }
                }

                floatToolbar.querySelectorAll('.toolbar-btn').forEach(btn => {
                    btn.addEventListener('click', () => {
                        const tag = btn.dataset.tag;
                        const start = textarea.selectionStart;
                        const end = textarea.selectionEnd;
                        const text = textarea.value;
                        const selected = text.substring(start, end);

                        let replacement = '';
                        if (tag === '### ' || tag === '> ') {
                            replacement = tag + selected;
                        } else if (tag === '---') {
                            replacement = text.substring(0, start) + "\n---\n" + text.substring(end);
                            textarea.value = replacement;
                            triggerAutoSave();
                            return;
                        } else {
                            replacement = tag + selected + tag;
                        }

                        textarea.value = text.substring(0, start) + replacement + text.substring(end);
                        textarea.focus();
                        textarea.setSelectionRange(start + tag.length, start + tag.length + selected.length);
                        triggerAutoSave();
                    });
                });

                // --- v4.0: 近期访问逻辑 ---
                function updateRecentNotes() {
                    let recent = JSON.parse(localStorage.getItem('recent_notes') || '[]');
                    recent = recent.filter(n => n.name !== noteName);
                    recent.unshift({ name: noteName, time: Date.now() });
                    recent = recent.slice(0, 5);
                    localStorage.setItem('recent_notes', JSON.stringify(recent));
                    renderRecentNotes();
                }

                function renderRecentNotes() {
                    const recent = JSON.parse(localStorage.getItem('recent_notes') || '[]');
                    recentNotesList.innerHTML = recent.map(n => `
                        <a href="/${n.name}" class="list-item">
                            <div class="list-item-title">${n.name}</div>
                            <div class="list-item-meta">${new Date(n.time).toLocaleTimeString()}</div>
                        </a>
                    `).join('');
                }

                // --- v4.0: 搜索逻辑 ---
                let searchTimeout;
                searchInput.addEventListener('input', () => {
                    clearTimeout(searchTimeout);
                    const q = searchInput.value.trim();
                    if (!q) {
                        searchResults.style.display = 'none';
                        return;
                    }

                    searchTimeout = setTimeout(() => {
                        fetch(`/?search&q=${encodeURIComponent(q)}`)
                            .then(res => res.json())
                            .then(data => {
                                searchResults.style.display = 'flex';
                                searchResults.innerHTML = data.results.map(r => `
                                    <a href="/${r.name}" class="list-item">
                                        <div class="list-item-title">${r.name}</div>
                                        <div class="list-item-meta">更新于: ${new Date(r.updated_at * 1000).toLocaleDateString()}</div>
                                    </a>
                                `).join('');
                                if (data.results.length === 0) {
                                    searchResults.innerHTML = '<div style="padding:10px; font-size:12px; opacity:0.5;">未发现笔记</div>';
                                }
                            });
                    }, 300);
                });

                // --- 辅助功能 ---
                function updateWordCount() {
                    const text = textarea.value;
                    document.getElementById('word-count').textContent = `${text.trim() === '' ? 0 : text.trim().split(/\s+/).length} 字 | ${text.length} 字符`;
                }

                textarea.addEventListener('input', () => {
                    updateWordCount();
                    triggerAutoSave();
                });

                // --- 交互功能 ---
                copyButton.addEventListener('click', () => {
                    navigator.clipboard.writeText(textarea.value).then(() => showToast('内容已复制到剪贴板', 'success'));
                });

                copyLinkButton.addEventListener('click', () => {
                    navigator.clipboard.writeText(window.location.href).then(() => showToast('链接已复制，快去分享吧！', 'success'));
                });

                exportTxt.addEventListener('click', () => {
                    const blob = new Blob([textarea.value], { type: 'text/plain' });
                    const url = URL.createObjectURL(blob);
                    const a = document.createElement('a');
                    a.href = url;
                    a.download = `${noteName || 'note'}.txt`;
                    a.click();
                    showToast('正在导出文件...');
                });

                fullscreenButton.addEventListener('click', () => {
                    const container = document.querySelector('.main-container');
                    if (!document.fullscreenElement) {
                        container.requestFullscreen();
                        gsap.to(container, { borderRadius: 0, padding: 0, duration: 0.5 });
                    } else {
                        document.exitFullscreen();
                        gsap.to(container, { borderRadius: 24, padding: 0, duration: 0.5 });
                    }
                });

                toggleSidebar.addEventListener('click', () => {
                    const isCollapsed = sidebar.classList.contains('collapsed');
                    if (isCollapsed) {
                        sidebar.classList.remove('collapsed');
                        gsap.fromTo(sidebar, { x: 50, opacity: 0 }, { x: 0, opacity: 1, duration: 0.5, ease: "back.out" });
                    } else {
                        gsap.to(sidebar, { x: 50, opacity: 0, duration: 0.3, onComplete: () => sidebar.classList.add('collapsed') });
                    }
                });

                // --- 自动保存 ---
                let saveTimeout = null;
                function triggerAutoSave() {
                    clearTimeout(saveTimeout);
                    saveStatusIndicator.textContent = '⚡ 同步中...';
                    saveStatusIndicator.style.opacity = '1';

                    saveTimeout = setTimeout(() => {
                        let finalContent = textarea.value;
                        const isEnc = encryptToggle.checked;
                        if (isEnc && notePassword.value) {
                            finalContent = encrypt(finalContent, notePassword.value);
                        }

                        const formData = new URLSearchParams();
                        formData.append('text', finalContent);
                        formData.append('csrf_token', csrfToken);
                        formData.append('password', notePassword.value);
                        formData.append('expires_in', expiresIn.value);
                        formData.append('is_encrypted', isEnc);

                        fetch(location.pathname, {
                            method: 'POST',
                            body: formData,
                            headers: { 'X-CSRF-Token': csrfToken }
                        })
                            .then(res => {
                                if (res.ok) {
                                    saveStatusIndicator.textContent = i18n[currentLang].synced;
                                    setTimeout(() => saveStatusIndicator.style.opacity = '0.5', 2000);
                                } else {
                                    saveStatusIndicator.textContent = i18n[currentLang].sync_failed;
                                    showToast(i18n[currentLang].sync_failed, 'error');
                                }
                            });
                    }, 1000);
                }

                notePassword.addEventListener('input', triggerAutoSave);
                expiresIn.addEventListener('change', triggerAutoSave);
                encryptToggle.addEventListener('change', triggerAutoSave);

                // --- 初始化 ---
                initUI();
                updateRecentNotes();
                new QRCode(qrCodeContainer, {
                    text: window.location.href,
                    width: 120,
                    height: 120,
                    colorDark: "#1e293b",
                    colorLight: "#ffffff"
                });

                // --- v4.0 Pro: 多媒体上传 (拖拽 & 粘贴) ---
                textarea.addEventListener('dragover', (e) => {
                    e.preventDefault();
                    textarea.style.borderColor = 'var(--primary-gradient)';
                });

                textarea.addEventListener('dragleave', () => {
                    textarea.style.borderColor = 'var(--glass-border)';
                });

                textarea.addEventListener('drop', (e) => {
                    e.preventDefault();
                    textarea.style.borderColor = 'var(--glass-border)';
                    const files = e.dataTransfer.files;
                    if (files.length > 0) handleFileUpload(files[0]);
                });

                textarea.addEventListener('paste', (e) => {
                    const items = (e.clipboardData || e.originalEvent.clipboardData).items;
                    for (let index in items) {
                        const item = items[index];
                        if (item.kind === 'file') {
                            const blob = item.getAsFile();
                            handleFileUpload(blob);
                        }
                    }
                });

                function handleFileUpload(file) {
                    const formData = new FormData();
                    formData.append('file', file);

                    showToast('正在上传多媒体文件...', 'primary');
                    saveStatusIndicator.textContent = '📤 上传中...';
                    saveStatusIndicator.style.opacity = '1';

                    fetch('/?upload', {
                        method: 'POST',
                        body: formData
                    })
                        .then(res => res.json())
                        .then(data => {
                            if (data.url) {
                                const isImage = data.type === 'image';
                                const markdown = isImage ? `![图片](${data.url})\n` : `[视频](${data.url})\n`;
                                const start = textarea.selectionStart;
                                const end = textarea.selectionEnd;
                                const text = textarea.value;
                                textarea.value = text.substring(0, start) + markdown + text.substring(end);
                                textarea.focus();
                                textarea.setSelectionRange(start + markdown.length, start + markdown.length);
                                triggerAutoSave();
                                showToast('文件上传成功', 'success');
                            } else {
                                showToast(data.error || '上传失败', 'error');
                            }
                        })
                        .catch(() => {
                            showToast('网络错误，上传失败', 'error');
                        })
                        .finally(() => {
                            saveStatusIndicator.textContent = '已同步';
                            setTimeout(() => saveStatusIndicator.style.opacity = '0.5', 2000);
                        });
                }

                // --- v4.0 Ultimate: 快捷键支持 ---
                document.addEventListener('keydown', (e) => {
                    const isCtrl = e.ctrlKey || e.metaKey;
                    if (isCtrl) {
                        switch (e.key.toLowerCase()) {
                            case 's': e.preventDefault(); triggerAutoSave(); showToast('已手动触发同步', 'success'); break;
                            case 'e': e.preventDefault(); toggleButton.click(); break;
                            case 'm': e.preventDefault(); markdownButton.click(); break;
                            case 'f': e.preventDefault(); fullscreenButton.click(); break;
                        }
                    }
                    if (e.key === 'Escape') {
                        document.getElementById('shortcuts-modal').style.display = 'none';
                    }
                });

                document.getElementById('show-shortcuts').addEventListener('click', () => {
                    document.getElementById('shortcuts-modal').style.display = 'flex';
                });

                document.getElementById('close-shortcuts').addEventListener('click', () => {
                    document.getElementById('shortcuts-modal').style.display = 'none';
                });
            });
        </script>
        <div id="shortcuts-modal"
            style="position: fixed; top: 0; left: 0; width: 100%; height: 100%; background: rgba(0,0,0,0.8); backdrop-filter: blur(5px); z-index: 5000; display: none; align-items: center; justify-content: center;">
            <div class="main-container"
                style="max-width: 450px; width: 90%; background: rgba(15, 23, 42, 0.95); padding: 40px; border-radius: 20px; border: 1px solid var(--glass-border);">
                <h3 style="margin-bottom: 25px; text-align: center; font-size: 22px;">键盘快捷键</h3>
                <div style="display: flex; flex-direction: column; gap: 18px; margin-bottom: 30px;">
                    <div style="display: flex; justify-content: space-between; align-items: center;"><span>保存笔记</span> <code
                            style="background: rgba(255,255,255,0.1); padding: 4px 8px; border-radius: 4px;">Ctrl + S</code>
                    </div>
                    <div style="display: flex; justify-content: space-between; align-items: center;"><span>模式切换</span> <code
                            style="background: rgba(255,255,255,0.1); padding: 4px 8px; border-radius: 4px;">Ctrl + E</code>
                    </div>
                    <div style="display: flex; justify-content: space-between; align-items: center;"><span>Markdown</span>
                        <code
                            style="background: rgba(255,255,255,0.1); padding: 4px 8px; border-radius: 4px;">Ctrl + M</code>
                    </div>
                    <div style="display: flex; justify-content: space-between; align-items: center;"><span>全屏模式</span> <code
                            style="background: rgba(255,255,255,0.1); padding: 4px 8px; border-radius: 4px;">Ctrl + F</code>
                    </div>
                    <div style="display: flex; justify-content: space-between; align-items: center;"><span>快速复制</span> <code
                            style="background: rgba(255,255,255,0.1); padding: 4px 8px; border-radius: 4px;">Ctrl + C</code>
                    </div>
                </div>
                <button id="close-shortcuts" class="btn btn-primary" style="width: 100%;">我知道了</button>
            </div>
        </div>
    <?php endif; ?>
    </div>
</body>

</html>