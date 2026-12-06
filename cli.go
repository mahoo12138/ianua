package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"ianua/internal/auth"
	icrypto "ianua/internal/crypto"
	"ianua/internal/store"
)

func runCLI(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printCLIUsage(stderr)
		return 2
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "backup":
		return cliBackup(rest, stdout, stderr)
	case "reset-owner":
		return cliResetOwner(rest, stdout, stderr)
	case "reset-password":
		return cliResetPassword(rest, stdout, stderr)
	case "help", "-h", "--help":
		printCLIUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "未知命令: %s\n", sub)
		printCLIUsage(stderr)
		return 2
	}
}

func printCLIUsage(w io.Writer) {
	fmt.Fprintln(w, "用法: ianua [command] [flags]")
	fmt.Fprintln(w, "可用子命令:")
	fmt.Fprintln(w, "  backup          使用 VACUUM INTO 创建一致性数据库热备份")
	fmt.Fprintln(w, "  reset-owner     紧急将站点所有权重置给指定邮箱账号")
	fmt.Fprintln(w, "  reset-password  紧急重置指定邮箱账号的登录密码并吊销所有会话")
}

func defaultDBPath() string {
	if v := strings.TrimSpace(os.Getenv("DB_PATH")); v != "" {
		return v
	}
	return "/data/ianua.db"
}

func cliBackup(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("backup", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dbPath := fs.String("db", defaultDBPath(), "SQLite database path")
	outPath := fs.String("out", "", "Destination backup file path (required)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*outPath) == "" {
		fmt.Fprintln(stderr, "错误: 必须指定 -out 备份文件路径")
		return 2
	}
	st, err := store.Open(*dbPath)
	if err != nil {
		fmt.Fprintf(stderr, "打开数据库失败 (%s): %v\n", *dbPath, err)
		return 1
	}
	defer st.Close()

	if err := st.BackupTo(context.Background(), *outPath); err != nil {
		fmt.Fprintf(stderr, "备份失败: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "备份完成: %s\n", *outPath)
	return 0
}

func cliResetOwner(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("reset-owner", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dbPath := fs.String("db", defaultDBPath(), "SQLite database path")
	email := fs.String("email", "", "Target user email (required)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	normEmail := strings.ToLower(strings.TrimSpace(*email))
	if normEmail == "" {
		fmt.Fprintln(stderr, "错误: 必须指定 -email")
		return 2
	}
	st, err := store.Open(*dbPath)
	if err != nil {
		fmt.Fprintf(stderr, "打开数据库失败 (%s): %v\n", *dbPath, err)
		return 1
	}
	defer st.Close()

	ctx := context.Background()
	u, err := st.GetUserByEmail(ctx, normEmail)
	if err != nil {
		fmt.Fprintf(stderr, "未找到用户 %s: %v\n", normEmail, err)
		return 1
	}
	if u.State != "active" {
		fmt.Fprintf(stderr, "用户 %s 已停用，无法设为站点所有者\n", normEmail)
		return 1
	}
	if err := st.SetOwner(ctx, u.ID, "cli"); err != nil {
		fmt.Fprintf(stderr, "设置所有者失败: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "站点所有者已重置为: %s (%s)\n", u.Email, u.ID)
	return 0
}

func cliResetPassword(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("reset-password", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dbPath := fs.String("db", defaultDBPath(), "SQLite database path")
	email := fs.String("email", "", "Target user email (required)")
	password := fs.String("password", "", "New password (min 8 chars; randomly generated if omitted)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	normEmail := strings.ToLower(strings.TrimSpace(*email))
	if normEmail == "" {
		fmt.Fprintln(stderr, "错误: 必须指定 -email")
		return 2
	}
	newPW := *password
	generated := false
	if newPW == "" {
		var err error
		newPW, err = icrypto.RandomBase64URL(12)
		if err != nil {
			fmt.Fprintf(stderr, "生成随机密码失败: %v\n", err)
			return 1
		}
		generated = true
	} else if err := auth.ValidatePassword(newPW, normEmail); err != nil {
		fmt.Fprintf(stderr, "错误: %s\n", err.Error())
		return 2
	}

	st, err := store.Open(*dbPath)
	if err != nil {
		fmt.Fprintf(stderr, "打开数据库失败 (%s): %v\n", *dbPath, err)
		return 1
	}
	defer st.Close()

	ctx := context.Background()
	u, err := st.GetUserByEmail(ctx, normEmail)
	if err != nil {
		fmt.Fprintf(stderr, "未找到用户 %s: %v\n", normEmail, err)
		return 1
	}
	hash, err := icrypto.HashPassword(newPW)
	if err != nil {
		fmt.Fprintf(stderr, "加密密码失败: %v\n", err)
		return 1
	}
	if err := st.UpdateUserPassword(ctx, u.ID, hash); err != nil {
		fmt.Fprintf(stderr, "更新密码失败: %v\n", err)
		return 1
	}
	_ = st.RevokeAllUserSessions(ctx, u.ID)
	_ = st.RevokeTokensByUser(ctx, u.ID)
	if generated {
		fmt.Fprintf(stdout, "已重置 %s 密码并吊销全部会话，临时新密码: %s\n", u.Email, newPW)
	} else {
		fmt.Fprintf(stdout, "已重置 %s 密码并吊销全部会话\n", u.Email)
	}
	return 0
}
