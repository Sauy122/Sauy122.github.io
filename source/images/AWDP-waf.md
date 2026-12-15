

# AWDP-waf

通用：上WAF、注释漏洞语句
PHP特性：基本上不会出现，没有FIX的实际意义
SQL注入：上WAF、addslashes() 函数过滤、预处理
SSTI：上WAF（SSTI只过滤{不行）
原型链污染：注释污染相关代码即可
文件上传：后缀强校验、文件内容WAF、MIMA头（最好一次都修上）
JAVA：注释、上调库版本、上WAF
代码审计：上WAF、注释漏洞代码

## php

### php执行命令waf

```php
<?php
highlight_file(__FILE__);
$cmd = $_GET['cmd'];
echo $cmd;
if(!preg_match("/\~|\`|\@|\#|\\$|\%|\^|\&|\*|\（|\）|\-|\=|\+|\{|\[|\]|\}|\'|\"|\<|\.|\>|\/|\?|\\\\|\||[0-9]|limiter|unparsed|gzhandler|quotes|ttyname|diff|decl|fileatime|type|implode|gzgetc|hexdec|strimwidth|encodings|function|shorthash|cfg|gmdate|fputcsv|xml|caches|sleep|finish|mlsd|peak|continue|interfaces|kill|register|aliases|aead|rewrite|pwhash|verify|chgrp|nanosleep|static|setgid|json|strchr|token|boolval|getmyinode|clearstatcache|ob|cdata|output|extract|loader|challenge|number|limit|rename|dh|gztell|rawlist|errors|value|uassoc|getpid|mx|modify|install|acos|strstr|digit|phpcredits|ftruncate|arsort|secretkey|linkinfo|tan|to|wordwrap|unshift|end|locations|from|byte|floor|secretbox|interface|printf|local|unregister|dir|bucket|reverse|bytes|flock|compare|getpwnam|getegid|checkdate|strrchr|uksort|pack|generichash|search|unpack|regenerate|html|constants|sqrt|chars|shuffle|scandir|values|exists|real|opendir|preg|sum|identifiers|setpgid|diskfreespace|stristr|getsid|grep|strpos|url|rehash|flip|full|backtrace|bin2base64|getservbyport|timezone|ed25519|language|finfo|digest|subject|scryptsalsa208sha256|alter|derive|timestamp|internal|ftell|max|funcs|context|regs|gzopen|uintersect|temp|detached|geteuid|subclass|save|keypair|levenshtein|timeout|ns|index|stripslashes|expire|drivers|addcslashes|rad2deg|parser|decbin|strnatcasecmp|gethostbyname|sin|meta|udiff|sent|apply|crypto|acosh|substr|log|ssl|fileperms|remove|dtd|options|included|call|fputs|writable|mem|splice|request|property|size|sprintf|in|mail|of|round|feof|realpath|seed|on|strtr|unset|localtime|strpbrk|tanh|gzcompress|recvfrom|strnatcmp|current|pkcs7|filemtime|struct|params|chown|graph|fstat|long2ip|sodium|traits|alpha|lstat|session|path|sunset|urlencode|executable|tick|indent|natsort|string|asinh|stripcslashes|rmdir|strripos|fastcgi|convert|pop|hebrevc|open|strtoupper|trim|sapi|magic|seal|getimagesize|sendto|autoload|implicit|send|ukey|history|floatval|ref|arg|quoted|format|strcspn|iptcembed|getloadavg|intval|uri|lower|nb|initgroups|multisort|name|mimeheader|total|phpversion|pi|list|fgetcsv|rekey|rawurlencode|rewind|user|getgroups|iterator|exception|octdec|ftp|bindec|quote|details|getpgid|strftime|pasv|strncasecmp|crc32|getmygid|into|coding|iv|init|new|closedir|fmod|deg2rad|instruction|quotemeta|escapeshellarg|doubleval|sub|rot13|sinh|restore|gzuncompress|log10|gzread|commit|gethostbynamel|mime|gmstrftime|usort|namespace|filegroup|csr|mkfifo|record|element|mberegi|len|disable|bin2hex|printable|lchgrp|combine|attribute|gzpassthru|gethostbyaddr|cache|settype|mbereg|runtime|load|xmlwriter|setegid|syslog|sun|nl2br|asort|fseek|gethostname|pos|set|getservbyname|site|abbr|mhash|kx|vsprintf|expm1|popen|push|eregi|umask|getpgrp|gzdecode|uses|module|repeat|close|connect|openssl|s2k|declared|default|isatty|float|debug|system|getallheaders|contents|chr|abbreviations|getprotobyname|ezmlm|ntop|fnmatch|x509|fprintf|gzeof|rsort|uname|addslashes|pk|getmxrr|gmmktime|func|vars|character|checkpurpose|image|getrandmax|source|handlers|auth|cert|extension|dirname|apache|getcsv|class|hypot|soundex|start|vprintf|first|pair|redisplay|space|array|build|use|cos|fscanf|block|socket|callable|getimagesizefromstring|notation|setlocale|fill|iptcparse|hash|word|parse|forward|get|transitions|mbregex|compact|gzgetss|flush|map|compute|sys|alloc|fgetss|sign|getdate|spl|usleep|length|uudecode|gzgets|put|methods|errno|uuencode|bool|lcfirst|location|systype|files|strrpos|key|localeconv|getrusage|prev|rtrim|pbkdf2|random|gc|tags|ftok|available|define|sort|scalarmult|deflate|dom|range|crypt|has|buffer|pow|regex|lock|hex2bin|match|closelog|is|reduce|stat|enable|setpos|resolve|sha1|assert|all|functions|gettimeofday|pull|gzclose|dechex|uasort|append|getgid|connection|var|classes|clean|null|gzrewind|accept|prepend|lcg|column|xchacha20poly1305|sunrise|detect|strcmp|select|uploaded|alnum|openlog|trigger|spki|update|strrichr|getenv|numeric|natcasesort|change|getgrnam|zlib|ctype|stripos|getrlimit|blocking|id|putenv|tmpfile|reporting|cycles|abs|getpwuid|browser|lchown|processing|constant|setcookie|print|args|alias|unserialize|sizeof|fget|rawurldecode|getprotobynumber|libxml|import|explode|cosh|unlink|pclose|level|privatekey|file|ucwords|getlogin|quit|strip|keygen|loaded|simplexml|filectime|assoc|infinite|encoding|symlink|strncmp|memcmp|cipher|escapeshellcmd|supports|move|http|secretstream|wrapper|htmlentities|response|make|fsockopen|gzwrite|export|getuid|mbsplit|money|highlight|pathinfo|ord|line|ceil|zend|filter|writeable|rewinddir|product|resources|split|gzencode|decode|wrappers|base64|shift|gpc|private|server|passthru|curve|and|krsort|handler|isodate|pdo|ietf|atan|gzputs|ireplace|ltrim|flags|atanh|touch|hebrev|punct|include|vfprintf|status|fread|memzero|utf8|header|gzseek|similar|keys|unpad|external|immutable|log1p|filetype|order|char|called|metaphone|seteuid|rand|final|intdiv|times|strerror|strlen|xdigit|show|slice|getpos|atan2|serialize|pkcs12|mktime|getcwd|readfile|cntrl|setsid|nl|copy|hmac|pad|posix|cyr|disk|strtok|merge|info|pseudo|time|readgzfile|htmlspecialchars|nice|fgets|entity|comment|ini|implements|getmyuid|algos|ignore|readlink|md|memory|getopt|method|login|fwrite|until|aborted|fopen|preferred|intersect|gzinflate|mkdir|error|defined|fclose|strtotime|tempnam|next|strspn|callback|variables|scrub|date|mb|public|input|ctermid|reset|strcasecmp|fingerprint|hrtime|usage|whitespace|msg|content|getgrgid|needs|ip2long|decrypt|cookie|xor|strcoll|langinfo|publickey|decoct|setrawcookie|srand|strwidth|enabled|free|check|checkdnsrr|stream|getregs|strval|fpm|kdf|pkey|chmod|nan|min|required|shutdown|names|fpassthru|case|chacha20poly1305|setrlimit|scalar|filesize|nlist|collect|equals|aes256gcm|exec|upper|shell|urldecode|getmypid|delete|chunk|fgetc|mt|gzdeflate|strptime|terminate|fileinode|read|encode|count|scanned|option|ucfirst|exp|clear|version|num|microtime|replace|streams|data|sk|dump|create|walk|increment|readable|readdir|numericentity|document|text|gettype|sscanf|getppid|fileowner|object|link|str|double|trait|long|encrypt|query|destroy|kana|int|filters|recursive|each|mdtm|fflush|chdir|finite|dns|extensions|mknod|headers|strtolower|join|proc|cdup|base|pfsockopen|base642bin|raw|setuid|md5|php|attlist|curve25519|parents|abort|getlastmod|uniqid|table|asin|interval|iconv|fput|substitute|last|pton|password|pwd|inet|countable|translation|client|transports|readline|strrev|glob|resource|zval|integer|parent|strcut|ereg|box|idate|inflate|chop|unique|gzfile|iterable|net|add|code|hkdf|write|ksort|completion|offset|access|require|echo|if/i", $cmd)){
    eval($cmd);
}else{
    echo "?";
}
```

### thinkphp框架防护

把这个waf直接上到public/index.php最前面

可以防住所有的tp框架漏洞

```php
foreach($_REQUEST as $key=>$value) {
    $_POST[$key] = preg_replace("/construct|get|call_user_func|load|invokefunction|Session|phpinfo|param1|Runtime|assert|input|dump|checkcode|union|select|updatexml|@/i",'',$value);
    $_GET[$key] = preg_replace("/construct|get|call_user_func|load|invokefunction|Session|phpinfo|param1|Runtime|assert|input|dump|checkcode|union|select|updatexml|@/i",'',$value);
}
```

### php中get和post限制

```php
$str1 ="";
foreach ($_POST as $key => $value) {
    $str1.=$key;
    $str1.=$value;
}
$str2 ="";
foreach ($_GET as $key => $value) {
    $str2.=$key;
    $str2.=$value;
}
if (preg_match("/system|tail|flag|\'|\"|\<|\{|\}|exec|base64|phpinfo|<\?|\"/i", $str1)||preg_match("/system|tail|flag|\'|\"|\<|\{|\}|exec|base64|phpinfo|<\?|\"/i", $str2)) {
    die('no!');
}
```

### php-rce-sql-xss-xxe

```php
//RCE
function wafrce($str){
	return !preg_match("/openlog|syslog|readlink|symlink|popepassthru|stream_socket_server|scandir|assert|pcntl_exec|fwrite|curl|system|eval|assert|flag|passthru|exec|chroot|chgrp|chown|shell_exec|proc_open|proc_get_status|popen|ini_alter|ini_restore/i", $str);
}

//以下这个可以用短标签+反引号+通配符绕过过滤
preg_match("/\^|\||\~|assert|print|include|require|\(|echo|flag|data|php|glob|sys|phpinfo|POST|GET|REQUEST|exec|pcntl|popen|proc|socket|link|passthru|file|posix|ftp|\_|disk|tcp|cat|tac/i", $str);


//SQL
function wafsqli($str){
	return !preg_match("/select|and|\*|\x09|\x0a|\x0b|\x0c|\x0d|\xa0|\x00|\x26|\x7c|or|into|from|where|join|sleexml|extractvalue|+|regex|copy|read|file|create|grand|dir|insert|link|server|drop|=|>|<|;|\"|\'|\^|\|/i", $str);
}


if (preg_match("/select|flag|union|\\\\$|\'|\"|--|#|\\0|into|alert|img|prompt|set|/\*|\x09|\x0a|\x0b|\x0c|\0x0d|\xa0|\%|\<|\>|\^|\x00|\#|\x23|[0-9]|file|\=|or|\x7c|select|and|flag|into|where|\x26|\'|\"|union|\`|sleep|benchmark|regexp|from|count|procedure|and|ascii|substr|substring|left|right|union|if|case|pow|exp|order|sleep|benchmark|into|load|outfile|dumpfile|load_file|join|show|select|update|set|concat|delete|alter|insert|create|union|or|drop|not|for|join|is|between|group_concat|like|where|user|ascii|greatest|mid|substr|left|right|char|hex|ord|case|limit|conv|table|mysql_history|flag|count|rpad|\&|\*|\.|/is",$s)||strlen($s)>50){
    header("Location: /");
    die();
  }


//XSS
function wafxss($str){
	return !preg_match("/\'|http|\"|\`|cookie|<|>|script/i", $str);
}


function wafrce($str){
	return !preg_match("/openlog|syslog|readlink|symlink|popepassthru|stream_socket_server|scandir|assert|pcntl_exec|fwrite|curl|system|eval|assert|flag|passthru|exec|chroot|chgrp|chown|shell_exec|proc_open|proc_get_status|popen|ini_alter|ini_restore/i", $str);
}

function wafsqli($str){
	return !preg_match("/select|and|\*|\x09|\x0a|\x0b|\x0c|\x0d|\xa0|\x00|\x26|\x7c|or|into|from|where|join|sleexml|extractvalue|+|regex|copy|read|file|create|grand|dir|insert|link|server|drop|=|>|<|;|\"|\'|\^|\|/i", $str);
}

function wafxss($str){
	return !preg_match("/\'|http|\"|\`|cookie|<|>|script/i", $str);
}


```

```php
// fix后(XXE)
<?php
    function is_user_exists($username, $user_info_dir): bool
    {
        $dirs = array_filter(glob($user_info_dir . '/*'), 'is_dir');
        foreach ($dirs as $dir) {
            $dirName = basename($dir);
            if($dirName === $username) return true;

        }
        return false;
    }

    function register_user($username, $user_info_dir, $user_xml){
        $r = "/php|read|flag/i";
        $username = preg_replace($r,"",$username);
        $user_dir_name = $user_info_dir.$username;
        mkdir($user_dir_name, 0777);
        file_put_contents($user_dir_name.'/'.$username.".xml", $user_xml);
    }

    function get_user_record($username, $user_info_dir)
    {
        $r = "/php|read|flag/i";
        $username = preg_replace($r,"",$username);
        $user_info_xml = file_get_contents($user_info_dir.$username.'/'.$username.'.xml');
        $dom = new DOMDocument();
        $dom->loadXML($user_info_xml, LIBXML_NOENT | LIBXML_DTDLOAD);
        return simplexml_import_dom($dom);
    }

```

### sql注入修复

#### **用addslashes() 函数过滤**

```
addslashes() 函数返回在预定义字符之前添加反斜杠的字符串。
预定义字符是：
单引号（'）
双引号（"）
反斜杠（\）
NULL
该函数可用于为存储在数据库中的字符串以及数据库查询语句准备字符串。
```

```php
$username = $_GET['username'];
$password = $_GET['password'];

$username = addslashes($username);
$password = addslashes($password);

if (isset($_GET['username']) && isset($_GET['password'])) {
    $sql = "SELECT * FROM users WHERE username = '$username' AND password = '$password'";
```

#### 预处理（mysql+pod）

漏洞源码

```php
<?php
error_reporting(0);
include 'dbConnect.php';
$username = $_GET['username'];
$password = $_GET['password'];
if (isset($_GET['username']) && isset($_GET['password'])) {
    $sql = "SELECT * FROM users WHERE username = '$username' AND password = '$password'";
    $result = $mysqli->query($sql);
    if (!$result)
        die(mysqli_error($mysqli));
    $data = $result->fetch_all(); // 从结果集中获取所有数据
    if (!empty($data)) {
        echo '登录成功！';
    } else {
        echo "用户名或密码错误";
    }
}
?>
```

**mysql预处理**

```
使用 预处理语句（Prepared Statement）。
使用 参数绑定（bind_param）。
参数值 $username、$password 不会直接拼接进 SQL 语句，而是以参数形式发送给数据库
```

```php
<?php
error_reporting(0);
include 'dbConnect.php';
$username = $_GET['username'];
$password = $_GET['password'];
if (isset($_GET['username']) && isset($_GET['password'])) {
    $template = $mysqli->prepare("SELECT * FROM users WHERE username = ? AND password = ?");
    $template->bind_param("ss", $username, $password);
    $exe = $template->execute();
    if(!$exe){
        die('error');
    }
    $template->store_result();
    $data = $template->num_rows; // 获取结果集中的行数
    if (!empty($data)) {
        echo '登录成功！';
    } else {
        echo "用户名或密码错误";
    }
}
?>
```

![img](https://img-blog.csdnimg.cn/img_convert/74df3b254fe4c982eb6e67fa3704b1f4.png)

**PDO 预处理**

```php
<?php
//省略......
$name = $_GET['username'];
$passwd = $_GET['password'];

try{
    $conn = new PDO("mysql:host=$serve;dbname=$dbname", $username, $password);
    $conn->setAttribute(POD::ATTR_EMULATE_PREARES, false);
    if(isset($_GET['username']) && isset($_GET['password'])){
        $stmt = $conn->prepare("SELECT * FROM users WHERE username = :username AND password = :password");
        $stmt->bindParam(':name', $name);
        $stmt->bindParam(':passwd', $passwd);
        $exe = $stmt->execute();
        if(!$exe){
            die('error');
        };
        $result = $stmt->fetchAll();
        if(!empty($result)){
            echo "Login Success!";
        }
        else{
            echo "Login Failed!";
        }
    }
}catch(PDOException $e){
    echo "Connection failed: " . $e->getMessage();
}
$conn = null;
?>
```

![img](https://img-blog.csdnimg.cn/img_convert/be9d05a12d89448d0e0d10439507740d.png)

```
function wafsqli($str){
	return !preg_match("/select|and|\*|\x09|\x0a|\x0b|\x0c|\x0d|\xa0|\x00|\x26|\x7c|or|into|from|where|join|sleexml|extractvalue|+|regex|copy|read|file|create|grand|dir|insert|link|server|drop|=|>|<|;|\"|\'|\^|\|/i", $str);
}
$username = addslashes($username);
$password = addslashes($password);
```



### .htaccess

可能会判定宕机

```
<IfModule mod_rewrite.c>
deny from all
</IfModule>
```

```
<IfModule mod_rewrite.c>
    RewriteEngine On
    RewriteRule \.ph.*$ - [F]
</IfModule>
```

```
<IfModule mod_rewrite.c>
    RewriteEngine On
    RewriteRule ^\.index\.php$ - [F]
</IfModule>
```

### 文件上传

后缀名waf最好是白名单只允许上传什么

apache解析漏洞记得只允许一个.出现

```PHP
<?php
// $path = "./uploads";
error_reporting(0);
$path = "./uploads";
$content = file_get_contents($_FILES['myfile']['tmp_name']);
$allow_content_type = array("image/png");
$type = $_FILES["myfile"]["type"];
if (!in_array($type, $allow_content_type)) {
    die("只允许png哦!<br>");
}

//修改点1
$allow_ext = array(".png");
$file_name=$_FILES["myfile"]['name'];
$_FILES["myfile"]['name'] = str_replace(".ph","",$_FILES["myfile"]['name']);
$file_ext = strrchr($file_name, '.');
$file_ext = strtolower($file_ext); //转换为小写
$file_ext = str_ireplace('::$DATA', '', $file_ext);//去除字符串::$DATA
$file_ext = trim($file_ext); //收尾去空
if (!in_array($file_ext, $allow_ext)) {
    die("只允许png哦!<br>");
}

//修改点2
if (preg_match('/(php|script|xml|user|htaccess|\<\?|\<\?\=|eval|system|assert|fllllagg|f\*|\/f|cat|POST|GET|\$\_|exec)/i', $content)) {
    // echo "匹配成功!";
    die('鼠鼠说你的内容不符合哦0-0');
} else {
    $file = $path . '/' . $_FILES['myfile']['name'];
    echo $file;

    if (move_uploaded_file($_FILES['myfile']['tmp_name'], $file)) {
        file_put_contents($file, $content);
        echo 'Success!<br>';
    } else {
        echo 'Error!<br>';
    }
}
?>


```

```PHP
<?php
header("Content-type: text/html;charset=utf-8");
error_reporting(1);

define("WWW_ROOT",$_SERVER['DOCUMENT_ROOT']);
define("APP_ROOT",str_replace('\\','/',dirname(__FILE__)));
define("APP_URL_ROOT",str_replace(WWW_ROOT,"",APP_ROOT));
define("UPLOAD_PATH", "upload");
?>
<?php



$is_upload = false;
$msg = null;
if (isset($_POST['submit'])) {
    if (file_exists(UPLOAD_PATH)) {
        $deny_ext = array(".jpg",".png",".jpeg");         //【修改点一】
        $file_name = trim($_FILES['upload_file']['name']);
        $file_ext = strrchr($file_name, '.');
        $file_ext = strtolower($file_ext); //转换为小写
        $file_ext = str_ireplace('::$DATA', '', $file_ext);//去除字符串::$DATA
        $file_ext = trim($file_ext); //收尾去空

        if (in_array($file_ext, $deny_ext)&&substr_count($_FILES['upload_file']['name'], '.')===1) {//【修改点二】
            $temp_file = $_FILES['upload_file']['tmp_name'];
            $img_path = UPLOAD_PATH.'/'.$file_name;
            if (move_uploaded_file($temp_file, $img_path)) {
                $is_upload = true;
            } else {
                $msg = '上传出错！';
            }
        } else {
            $msg = '此文件不允许上传!';
        }
    } else {
        $msg = UPLOAD_PATH . '文件夹不存在,请手工创建！';
    }
}
?>
```

waf

```
<?php
$allowed_extensions = array("jpg", "png", "gif"); // 允许上传的文件后缀名

    $filename = $_FILES["file"]["name"];
    $extension = strtolower(pathinfo($filename, PATHINFO_EXTENSION)); // 获取文件后缀名并转换为小写
    
    if (!in_array($extension, $allowed_extensions)) { // 检查文件后缀名是否在允许上传的列表中
     echo "不允许上传该类型的文件！";
        
    } else {
        $target_file = "uploads/" . basename($filename); // 为上传文件指定目标路径
        move_uploaded_file($_FILES["file"]["tmp_name"], $target_file); // 将文件从临时目录移动到目标路径
        echo "文件上传成功！";
    }
} 
```



### xss

```
function wafxss($str){
	return !preg_match("/\'|http|\"|\`|cookie|<|>|script/i", $str);
}
```

### 命令执行

```
function wafrce($str){
	return !preg_match("/openlog|syslog|readlink|symlink|popepassthru|stream_socket_server|scandir|assert|pcntl_exec|fwrite|curl|system|eval|assert|flag|passthru|exec|chroot|chgrp|chown|shell_exec|proc_open|proc_get_status|popen|ini_alter|ini_restore/i", $str);
}
```

### 目录穿越waf

```
$action = (isset($_GET['action']) ? $_GET['action'] : 'home.php');
$deny_ext = array("..","../");
if (in_array($action, $deny_ext)){
    if (file_exists($action)) {
        include $action;
            } else {
                echo "File not found!";
            }
		}
```

## java

具体漏洞耄耋不知道啊。。。我不会jvav

不要想攻击了好吧 能吃到fix的分都不错了

fix使用jareditor插件 直接把jar包作为外部库导入

![image-20251021134754338](C:\Users\sauy\AppData\Roaming\Typora\typora-user-images\image-20251021134754338.png)

![image-20251021134813509](C:\Users\sauy\AppData\Roaming\Typora\typora-user-images\image-20251021134813509.png)

![image-20251021135010100](C:\Users\sauy\AppData\Roaming\Typora\typora-user-images\image-20251021135010100.png)

![QQ_1761025877985](C:\Users\sauy\AppData\Local\Temp\QQ_1761025877985.png)

直接修改就可以 改好了先点击save再点击build jar就生成好了

然后进入终端 `java -jar *.jar`如果正常运行 那就是成功编译jar包

### sql注入

```python
//fix
import java.util.regex.Pattern;

public class MaliciousInputChecker {

    public static void main(String[] args) {
        String input = "SELECT * FROM users WHERE id = 1 OR 1=1";
  
    }

    public static boolean isMalicious(String input, String[] maliciousStrings) {
        input = input.toLowerCase();

        for (int i = 0; i < maliciousStrings.length; i++) {
            Pattern pattern = Pattern.compile(maliciousStrings[i], Pattern.CASE_INSENSITIVE);
            if (pattern.matcher(input).find()) {
                return true;
            }
        }

        return false;
    }

}
```

### 黑名单类

```java
package org.example.security;

import org.yaml.snakeyaml.DumperOptions;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;
import org.yaml.snakeyaml.representer.Representer;

import java.io.IOException;
import java.io.InputStream;
import java.io.InvalidClassException;
import java.io.ObjectInputStream;
import java.io.ObjectStreamClass;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Java 反序列化 / YAML / 表达式 攻击载荷黑名单。
 *
 * <p>设计目标：在<b>不影响正常业务</b>的前提下，拦截绝大多数已知 Java 攻击链
 * （ysoserial、marshalsec、SnakeYAML、Jackson 多态、JNDI 注入、SpEL/OGNL、
 * 模板注入等）所需的“危险类”。
 *
 * <p>三层防护：
 * <ol>
 *   <li>{@link #isBlocked(String)} —— 类名黑名单，供 YAML / 多态反序列化 / 反射入口调用；</li>
 *   <li>{@link #isBlockedForDeserialization(String)} —— 更严格的 ObjectInputStream 专用黑名单；</li>
 *   <li>{@link #scanPayload(String)} —— 原始报文文本特征扫描（兜底，用于 HTTP 入口）。</li>
 * </ol>
 *
 * <p><b>重要：黑名单是补丁，不是终点。</b> 反序列化入口应优先使用白名单
 * （SnakeYAML 用 {@link #safeYaml()}，Jackson 用 PolymorphicTypeValidator，
 * 原生反序列化用 {@link #newSafeObjectInputStream(InputStream)}）。本类用于
 * 在无法改造全部调用点时的纵深防御，以及拦截“将来才出现”的变种中复用已知 gadget 的部分。
 *
 * <p>线程安全：静态初始化后只读；{@link #addAllowedPrefix(String)} 建议仅在启动阶段调用。
 */
public final class JavaPayloadBlacklist {

    private JavaPayloadBlacklist() {
    }

    /* =====================================================================
     *  1. 白名单（命中即放行，用于消除误伤）
     * ===================================================================== */

    /** 业务自有包前缀。这些包下的类永远不拦截。默认已包含本项目包。 */
    private static final Set<String> ALLOW_PREFIX = new LinkedHashSet<String>(Arrays.asList(
            "org.example.",
            "com.example."
    ));

    /* =====================================================================
     *  2. 黑名单数据
     * ===================================================================== */

    /** 精确类名黑名单 */
    private static final Set<String> DENY_EXACT = new HashSet<String>();

    /** 包/类前缀黑名单（统一以 "." 结尾） */
    private static final Set<String> DENY_PREFIX = new LinkedHashSet<String>();

    /** 仅反序列化场景生效的精确黑名单 */
    private static final Set<String> DESER_EXACT = new HashSet<String>();

    /** 仅反序列化场景生效的前缀黑名单 */
    private static final Set<String> DESER_PREFIX = new LinkedHashSet<String>();

    private static void exact(String... names) {
        DENY_EXACT.addAll(Arrays.asList(names));
    }

    private static void prefix(String... prefixes) {
        for (String p : prefixes) {
            DENY_PREFIX.add(p.endsWith(".") ? p : p + ".");
        }
    }

    private static void deserExact(String... names) {
        DESER_EXACT.addAll(Arrays.asList(names));
    }

    private static void deserPrefix(String... prefixes) {
        for (String p : prefixes) {
            DESER_PREFIX.add(p.endsWith(".") ? p : p + ".");
        }
    }

    static {
        /* ---------- 1) 命令执行 / 进程 ---------- */
        exact(
                "java.lang.Runtime",
                "java.lang.ProcessBuilder",
                "java.lang.ProcessImpl",
                "java.lang.UNIXProcess",
                "java.lang.ProcessEnvironment"
        );
        prefix("java.lang.ProcessBuilder$", "java.lang.Runtime$");

        /* ---------- 2) 反射 / 类加载 / 动态代理 ---------- */
        exact(
                "java.lang.reflect.Method",
                "java.lang.reflect.Constructor",
                "java.lang.reflect.Field",
                "java.lang.reflect.Proxy",
                "java.lang.invoke.MethodHandle",
                "java.lang.invoke.MethodHandles",
                "java.lang.invoke.MethodType",
                "java.lang.ClassLoader",
                "java.net.URLClassLoader",
                "java.security.SecureClassLoader",
                "sun.misc.Unsafe"
        );
        prefix(
                "java.lang.reflect.",
                "java.lang.invoke.",
                "sun.reflect.",
                "jdk.internal.reflect."
        );

        /* ---------- 3) JNDI / LDAP / RMI / JMX ---------- */
        prefix(
                "javax.naming.",
                "com.sun.jndi.",
                "sun.rmi.",
                "java.rmi.",
                "javax.management.remote.",
                "org.springframework.jndi."
        );

        /* ---------- 4) 脚本引擎（ScriptEngineManager gadget 核心） ---------- */
        prefix("javax.script.", "jdk.nashorn.", "com.sun.script.");

        /* ---------- 5) 字节码 / 模板编译（TemplatesImpl 系） ---------- */
        exact(
                "com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl",
                "org.apache.xalan.xsltc.trax.TemplatesImpl",
                "com.sun.org.apache.xalan.internal.xsltc.runtime.AbstractTranslet"
        );
        prefix(
                "com.sun.org.apache.xalan.internal.xsltc.",
                "org.apache.xalan.xsltc.",
                "org.apache.bcel.",
                "com.sun.org.apache.bcel.",
                "javassist.",
                "org.objectweb.asm.",
                "net.bytebuddy."
        );

        /* ---------- 6) 模板引擎 SSTI ---------- */
        prefix(
                "freemarker.template.",
                "freemarker.core.",
                "org.apache.velocity.",
                "org.thymeleaf.",
                "com.mitchellbosecke.pebble.",
                "org.apache.jasper.",
                "com.sun.org.apache.jasper."
        );

        /* ---------- 7) Commons Collections / BeanUtils 系 ---------- */
        exact(
                "org.apache.commons.collections.functors.InvokerTransformer",
                "org.apache.commons.collections.functors.InstantiateTransformer",
                "org.apache.commons.collections.functors.ChainedTransformer",
                "org.apache.commons.collections.functors.ConstantTransformer",
                "org.apache.commons.collections.functors.FactoryTransformer",
                "org.apache.commons.collections.functors.ClosureTransformer",
                "org.apache.commons.collections.functors.TransformerClosure",
                "org.apache.commons.collections.map.LazyMap",
                "org.apache.commons.collections.map.TransformedMap",
                "org.apache.commons.collections.map.DefaultedMap",
                "org.apache.commons.collections.keyvalue.TiedMapEntry",
                "org.apache.commons.collections4.functors.InvokerTransformer",
                "org.apache.commons.collections4.functors.InstantiateTransformer",
                "org.apache.commons.collections4.functors.ChainedTransformer",
                "org.apache.commons.collections4.functors.ConstantTransformer",
                "org.apache.commons.collections4.map.LazyMap",
                "org.apache.commons.collections4.map.DefaultedMap",
                "org.apache.commons.collections4.keyvalue.TiedMapEntry",
                "org.apache.commons.beanutils.BeanComparator",
                "org.apache.commons.beanutils.BeanUtils",
                "org.apache.commons.beanutils.PropertyUtils"
        );
        prefix(
                "org.apache.commons.collections.functors.",
                "org.apache.commons.collections4.functors.",
                "org.apache.commons.collections.map.",
                "org.apache.commons.collections4.map.",
                "org.apache.commons.collections.keyvalue.",
                "org.apache.commons.collections4.keyvalue.",
                "org.apache.commons.beanutils."
        );

        /* ---------- 8) Groovy ---------- */
        prefix(
                "org.codehaus.groovy.",
                "groovy.lang.",
                "org.apache.groovy.",
                "org.codehaus.groovy.runtime."
        );

        /* ---------- 9) Spring 系 gadget ---------- */
        exact(
                "org.springframework.aop.framework.JdkDynamicAopProxy",
                "org.springframework.aop.target.HotSwappableTargetSource",
                "org.springframework.aop.framework.AdvisedSupport",
                "org.springframework.transaction.jta.JtaTransactionManager",
                "org.springframework.beans.factory.config.PropertyPathFactoryBean",
                "org.springframework.context.support.ClassPathXmlApplicationContext",
                "org.springframework.context.support.FileSystemXmlApplicationContext",
                "org.springframework.http.converter.json.MappingJackson2HttpMessageConverter"
        );
        prefix(
                "org.springframework.expression.",
                "org.springframework.remoting.",
                "org.springframework.jndi."
        );

        /* ---------- 10) 数据源 / JDBC 驱动（JdbcRowSetImpl 系） ---------- */
        exact(
                "com.sun.rowset.JdbcRowSetImpl",
                "com.sun.rowset.JdbcRowSetResourceBundle",
                "javax.sql.rowset.BaseRowSet"
        );
        prefix(
                "com.mchange.v2.c3p0.",
                "com.sun.rowset.",
                "javax.sql.rowset.",
                "org.h2.",
                "com.mysql.",
                "com.mysql.cj.",
                "org.postgresql.",
                "oracle.jdbc.",
                "com.microsoft.sqlserver.",
                "org.apache.tomcat.dbcp.",
                "org.apache.commons.dbcp2."
        );

        /* ---------- 11) 中间件 / 应用服务器 gadget ---------- */
        prefix(
                "weblogic.",
                "com.bea.",
                "org.jboss.",
                "org.jboss.as.",
                "com.ibm.ws.",
                "com.ibm.ejs.",
                "org.apache.myfaces.",
                "javax.faces.",
                "org.primefaces.",
                "org.apache.catalina.",
                "org.apache.tomcat."
        );

        /* ---------- 12) 经典 readObject 触发器 ---------- */
        exact(
                "javax.management.BadAttributeValueExpException",
                "java.beans.EventHandler",
                "java.beans.Statement",
                "java.beans.Expression",
                "sun.reflect.annotation.AnnotationInvocationHandler",
                "com.sun.org.apache.bcel.internal.util.ClassLoader",
                "org.reflections.Reflections",
                "org.reflections.adapters.JavassistAdapter"
        );

        /* ---------- 13) 已知利用工具 / 框架命名空间 ---------- */
        prefix("ysoserial.", "com.nqzero.permit.", "marshalsec.")	;

        /* =====================================================================
         *  14) 反序列化专用加严项（正常 YAML / JSON 不会用到，但原生反序列化里
         *      这些类型几乎只出现在攻击链中）
         * ===================================================================== */
        deserExact(
                "java.net.URL",
                "java.net.InetAddress",
                "java.net.Socket",
                "java.io.File",
                "java.io.FileInputStream",
                "java.io.FileOutputStream",
                "java.io.RandomAccessFile",
                "java.nio.file.Files",
                "java.nio.file.Paths"
        );
    }

    /* =====================================================================
     *  3. 对外 API
     * ===================================================================== */

    /**
     * 追加业务包前缀（消除误伤）。建议只在应用启动阶段调用一次。
     *
     * @param pkgPrefix 形如 {@code "com.acme.biz"}，末尾点可省略
     */
    public static void addAllowedPrefix(String pkgPrefix) {
        if (pkgPrefix == null || pkgPrefix.trim().isEmpty()) {
            return;
        }
        String p = pkgPrefix.trim();
        if (!p.endsWith(".")) {
            p = p + ".";
        }
        synchronized (ALLOW_PREFIX) {
            ALLOW_PREFIX.add(p);
        }
    }

    /**
     * 类名黑名单判断（YAML tag、Jackson 多态、反射入口通用）。
     *
     * @param className 全限定类名，允许 {@code $} 内部类、数组描述符
     * @return true 表示应拒绝
     */
    public static boolean isBlocked(String className) {
        if (className == null || className.isEmpty()) {
            return false;
        }
        String name = normalize(className);
        if (isAllowed(name)) {
            return false;
        }
        return matches(name, DENY_EXACT, DENY_PREFIX);
    }

    /**
     * 反序列化专用加严判断（在 {@link #isBlocked(String)} 基础上追加网络/文件类型）。
     */
    public static boolean isBlockedForDeserialization(String className) {
        if (className == null || className.isEmpty()) {
            return false;
        }
        if (isBlocked(className)) {
            return true;
        }
        String name = normalize(className);
        if (isAllowed(name)) {
            return false;
        }
        return matches(name, DESER_EXACT, DESER_PREFIX);
    }

    /**
     * 断言类名安全，不安全则抛出 {@link InvalidClassException}。
     */
    public static void check(String className) throws InvalidClassException {
        if (isBlocked(className)) {
            throw new InvalidClassException(className, "blocked by JavaPayloadBlacklist");
        }
    }

    /* =====================================================================
     *  4. 文本特征扫描（HTTP 入口兜底）
     * ===================================================================== */

    /** 高置信度攻击特征。只放误报率极低的模式。 */
    private static final Pattern[] TEXT_SIGNATURES = new Pattern[]{
            // SnakeYAML 自定义全局 tag，且指向危险命名空间
            Pattern.compile("!!\\s*(?:javax\\.script|java\\.|javax\\.|com\\.sun|sun\\.|org\\.yaml\\.snakeyaml\\.constructor\\.Constructor)"),
            // Log4Shell 系
            Pattern.compile("\\$\\{\\s*(?:jndi|ldap|rmi|dns|nis|iiop)\\s*:"),
            Pattern.compile("\\$\\{\\s*\\$\\{"),
            // 原生序列化魔数（Base64 / 原始 / UTF 混淆）
            Pattern.compile("rO0AB[A-Za-z0-9+/=]{8,}"),
            Pattern.compile("\\xAC\\xED\\x00\\x05"),
            // Jackson / Fastjson 多态注入
            Pattern.compile("\"@type\"\\s*:\\s*\"(?:java|javax|com\\.sun|org\\.apache\\.commons\\.collections|org\\.springframework)"),
            Pattern.compile("\"@class\"\\s*:\\s*\"(?:java|javax|com\\.sun|org\\.apache\\.commons\\.collections|org\\.springframework)"),
            Pattern.compile("__class__"),
            // 高危类名直接出现
            Pattern.compile("TemplatesImpl|URLClassLoader|JdbcRowSetImpl|ScriptEngineManager|InvokerTransformer|JndiObjectFactoryBean")
    };

    /**
     * 扫描原始报文文本。
     *
     * @param text 请求体 / 配置内容
     * @return 命中的规则描述；未命中返回 {@code null}
     */
    public static String scanPayload(String text) {
        if (text == null || text.isEmpty()) {
            return null;
        }
        for (Pattern p : TEXT_SIGNATURES) {
            Matcher m = p.matcher(text);
            if (m.find()) {
                return "payload signature: " + p.pattern();
            }
        }
        return null;
    }

    /**
     * 判断字节流是否是 Java 原生序列化流（魔数 AC ED 00 05）。
     */
    public static boolean isJavaSerializedStream(byte[] data) {
        return data != null
                && data.length >= 4
                && (data[0] & 0xFF) == 0xAC
                && (data[1] & 0xFF) == 0xED
                && (data[2] & 0xFF) == 0x00
                && (data[3] & 0xFF) == 0x05;
    }

    /* =====================================================================
     *  5. 安全反序列化入口
     * ===================================================================== */

    /**
     * 创建受本黑名单保护的 {@link ObjectInputStream}。
     */
    public static ObjectInputStream newSafeObjectInputStream(InputStream in) throws IOException {
        return new SafeObjectInputStream(in);
    }

    /**
     * 受保护的反序列化流：在 {@code resolveClass} / {@code resolveProxyClass}
     * 阶段拦截危险类，并禁止动态代理（攻击链常用）。
     */
    public static final class SafeObjectInputStream extends ObjectInputStream {

        public SafeObjectInputStream(InputStream in) throws IOException {
            super(in);
        }

        @Override
        protected Class<?> resolveClass(ObjectStreamClass desc)
                throws IOException, ClassNotFoundException {
            if (isBlockedForDeserialization(desc.getName())) {
                throw new InvalidClassException(desc.getName(),
                        "blocked by JavaPayloadBlacklist");
            }
            return super.resolveClass(desc);
        }

        @Override
        protected Class<?> resolveProxyClass(String[] interfaces)
                throws IOException, ClassNotFoundException {
            for (String itf : interfaces) {
                if (isBlockedForDeserialization(itf)) {
                    throw new InvalidClassException(itf,
                            "blocked proxy interface by JavaPayloadBlacklist");
                }
            }
            return super.resolveProxyClass(interfaces);
        }
    }

    /**
     * 创建安全 {@link Yaml} 实例：SafeConstructor + 资源限制。
     *
     * <p>SafeConstructor 只允许基础类型，遇到任何自定义全局 tag
     * （如 {@code !!javax.script.ScriptEngineManager}）直接抛异常，
     * 从根上杜绝 YAML 反序列化 RCE。
     */
    public static Yaml safeYaml() {
        LoaderOptions opts = new LoaderOptions();
        opts.setAllowDuplicateKeys(false);
        opts.setMaxAliasesForCollections(50);   // 防 Billion Laughs
        opts.setAllowRecursiveKeys(false);
        opts.setCodePointLimit(3 * 1024 * 1024); // 防超长 payload

        DumperOptions dump = new DumperOptions();
        return new Yaml(new SafeConstructor(opts), new Representer(dump), dump, opts);
    }

    /* =====================================================================
     *  6. 内部工具
     * ===================================================================== */

    private static boolean isAllowed(String name) {
        synchronized (ALLOW_PREFIX) {
            for (String p : ALLOW_PREFIX) {
                if (name.startsWith(p)) {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean matches(String name, Set<String> exactSet, Set<String> prefixSet) {
        if (exactSet.contains(name)) {
            return true;
        }
        String outer = outerName(name);
        if (!outer.equals(name) && exactSet.contains(outer)) {
            return true;
        }
        for (String p : prefixSet) {
            if (name.startsWith(p) || outer.startsWith(p)) {
                return true;
            }
        }
        return false;
    }

    /** 归一化：去掉数组描述符、JVM 内部分隔符。 */
    private static String normalize(String n) {
        String s = n.trim();
        while (s.startsWith("[")) {
            s = s.substring(1);
        }
        if (s.startsWith("L") && s.endsWith(";")) {
            s = s.substring(1, s.length() - 1);
        }
        return s.replace('/', '.');
    }

    /** 取外部类名（{@code Foo$Bar} -> {@code Foo}）。 */
    private static String outerName(String n) {
        int i = n.indexOf('$');
        return i < 0 ? n : n.substring(0, i);
    }
}

```

## node.js

### 原型链污染

把下面的`input`改成题目的可控输入点即可

```php
const input = "awdwawdd";
const maliciousStrings = ["__proto__", "constructor", "prototype", "insert", "update", "truncate", "drop", "create", "\"", "'", " ", "{{", "}}","union", "select", "delete", "\"", "'", " ", "{{", "}}", ".","{","}","flag"];

function isMalicious(input, maliciousStrings) {
    input = input.toLowerCase();

    for (let i = 0; i < maliciousStrings.length; i++) {
        const pattern = new RegExp(maliciousStrings[i], "i");
        if (pattern.test(input)) {
            return true;
        }
    }

    return false;
}

if (isMalicious(input, maliciousStrings)) {
        console.log("输入参数包含恶意字符串");
} else {
    console.log("输入参数安全");
}

```

```php
// fix后
app.get('/profile', function (req, res) {
    ...
    ...
    ...
    ...
    ...

    const blacklist = [
        "outputFunctionName", "__proto__", "return", "global", "process", "mainModule", "constructor", "child", "execSync","escapeFunction", "client", "compileDebug", "prototype"
    ]

    for (let i = 0; i < blacklist.length; i++) {
        if (data.includes(blacklist[i])){
            return res.status(400).render('error', { code: 400, msg: 'hack' });
        }
    }
```

## python

### ssti

```python
black_list = ["{{","}}", "'", '"', '_', '[','.','%','+','|','(',')','{','}','\\','/']
        for tmp in black_list:
            if tmp in v:
                raise ValueError("note cannot contain a special character")
```

```python
# fix
@app.route("/", methods=["GET", "POST"])
def index():
	ip, port = re.findall(pattern,request.host).pop()
	if request.method == 'POST' and request.form.get("word"):
		word = request.form.get("word")
		black_list = ["{{","}}", "'", '"', '_', '[','.','%','+','|','(',')','{','}','\\','/','flag']
		for tmp in black_list:
			if tmp in word:
				word = "Hacker!"
		if not waf(word):
			word = "Hacker!"
	else:
		word = ""

	return render_template_string(content % (str(ip), str(port), str(word)))
```

### sql

写黑名单

```python
conn = sqlite3.connect('db.sqlite3')
cursor = conn.cursor()
cursor.execute("INSERT INTO sys_users (username, password, role) VALUES ( ? , ? , ? )", (username, password, role))
```

```python
content = ''

blacklist = ['\'','union','\"','select','(',')',',',' ','%']
for i in blacklist:
    if i in content.lower():
        exit()
```

### 黑名单

```python
content = ''

blacklist = ['\'','exec','\"','os','open','system','import','_','\\u','doc']
for i in blacklist:
    if i in content.lower():
        exit()

```

### ssrf

```
禁止 file load_file . / ./ ../ proc
```

## go

这个写在漏洞点前面，然后input替换成我们需要检测正则的字符串即可。检测到就会return结束。但是下面的正则写法依赖strings库

```go
import (
	"fmt"
	"strings"
)

func main() {
	var input string

	fmt.Print("请输入一个字符串：")
	fmt.Scanln(&input)

	maliciousStrings := []string{"union", "select", "delete", "insert", "update", "truncate", "drop", "create", "\"", "'", " ", "{{", "}}", ".","{","}","flag"}

	input = strings.ToLower(input) // 将输入转换为小写，便于匹配

	for _, s := range maliciousStrings {
		if strings.Contains(input, s) {
			return // 包含恶意字符串
		}
	}

```

下面的写法不依赖这个strings库

```GO
import (
	"fmt"
)

func main() {
	var input string

	fmt.Print("请输入一个字符串：")
	fmt.Scanln(&input)

	maliciousStrings := []string{"union", "select", "delete", "insert", "update", "truncate", "drop", "create", "\"", "'", " ", "{{", "}}", ".","{","}","flag"}

	if isMalicious(input, maliciousStrings) {
		return
	}
}


func isMalicious(input string, maliciousStrings []string) bool {
	input = stringToLower(input)

	for _, s := range maliciousStrings {
		if stringContains(input, s) {
			return true
		}
	}
	return false
}

func stringToLower(str string) string {
	runes := []rune(str)
	for i, r := range runes {
		if r >= 'A' && r <= 'Z' {
			runes[i] = r + ('a' - 'A')
		}
	}
	return string(runes)
}

func stringContains(str string, substr string) bool {
	strRunes := []rune(str)
	substrRunes := []rune(substr)

	for i := 0; i <= len(strRunes)-len(substrRunes); i++ {
		found := true
		for j := 0; j < len(substrRunes); j++ {
			if strRunes[i+j] != substrRunes[j] {
				found = false
				break
			}
		}
		if found {
			return true
		}
	}

	return false
}

```

