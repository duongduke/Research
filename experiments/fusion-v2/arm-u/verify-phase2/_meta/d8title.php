<?php
$db=getenv("DBN"); $user=$db; $pass=getenv("DBPASS");
$pdo=new PDO("mysql:host=armu-db;dbname=$db;charset=utf8mb4",$user,$pass);
$st=$pdo->query("SELECT data FROM config WHERE name=\"system.site\"");
$row=$st->fetch(PDO::FETCH_ASSOC);
if(!$row){fwrite(STDERR,"no system.site row\n");exit(3);}
$a=unserialize($row["data"]);
$a["name"]="Drupal"; $a["slogan"]="";
$up=$pdo->prepare("UPDATE config SET data=? WHERE name=\"system.site\"");
$up->execute([serialize($a)]);
foreach($pdo->query("SHOW TABLES LIKE \"cache_%\"")->fetchAll(PDO::FETCH_COLUMN) as $t){ $pdo->exec("TRUNCATE TABLE `$t`"); }
echo "ok name=".$a["name"]."\n";
