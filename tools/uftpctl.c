/* uftpctl: talks to a uFTP that is running, over its CONTROL_SOCKET; adduser and passwd edit the users of the configuration
   file (uftpd.cfg or USERS_FILE). */
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <termios.h>
#include <unistd.h>

#include "../library/configPaths.h"
#include "../library/openSsl.h"

#ifdef OPENSSL_ENABLED
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#define PASSWORD_SALT_BYTES 16
#define PASSWORD_HASH_BYTES 32
#define PASSWORD_SALT_CHARS 22
#define PASSWORD_HASH_CHARS 43
#endif

#define PATH_LENGTH 4096
#define LINE_LENGTH 4096
#define VALUE_LENGTH 1024
#define NAME_LENGTH 256
#define SECRET_LENGTH 256

static void usage(FILE *out, const char *program)
{
    fprintf(out,
            "Usage: %s [--socket PATH | --config FILE] COMMAND\n"
            "       %s [--config FILE] [--file PATH] [--iterations N] adduser\n"
            "       %s [--config FILE] [--file PATH] [--iterations N] passwd [NAME]\n\n"
            "  status              version, connections, transfers, certificate\n"
            "  who                 the connections\n"
            "  kick ID             close a connection (the ID is in `who`)\n"
            "  kick-user NAME      close the connections of a user\n"
            "  reload              read the TLS certificate again\n"
            "  adduser             add an FTP user to the configuration, asking for the values\n"
            "  passwd [NAME]       change the password of an FTP user\n\n"
            "adduser writes USER_n, PASSWORD_n and HOME_n (and the options that are given) to USERS_FILE if the configuration\n"
            "has one, or to the configuration file itself; --file chooses the file. The password is asked on the terminal,\n"
            "never on the command line, and saved as a PBKDF2-SHA256 hash; --iterations N (default 100000) chooses how many\n"
            "times it is hashed. The home directory is not made; uFTP --check tells what is missing. The file is saved with a\n"
            "copy of the previous one (.bak, .bak.1 ...).\n\n"
            "The socket is CONTROL_SOCKET of " LOCAL_CONFIGURATION_FILENAME ", or of "
            DEFAULT_CONFIGURATION_FILENAME ". Run it as root or as the user of the server.\n"
            "To check the configuration: uFTP --check\n", program, program, program);
}

/* ---- the configuration file ------------------------------------------------------------------------------------------------------ */

static const char *chosenConfiguration(const char *given)
{
    if (given != NULL)
        return given;
    if (access(LOCAL_CONFIGURATION_FILENAME, F_OK) == 0)
        return LOCAL_CONFIGURATION_FILENAME;
    return DEFAULT_CONFIGURATION_FILENAME;
}

/* NAME = value. Quotes keep the spaces of a value. 1 if the line is an assignment, 0 otherwise. */
static int parseAssignment(const char *line, char *name, size_t nameSize, char *value, size_t valueSize)
{
    const char *text = line + strspn(line, " \t");
    size_t length = 0, valueLength = 0;

    if (*text == '#' || *text == '\n' || *text == '\r' || *text == '\0')
        return 0;

    while (*text != '\0' && *text != ' ' && *text != '\t' && *text != '=' && *text != '\n' && *text != '\r')
    {
        if (length + 1 < nameSize)
            name[length] = *text;
        length++;
        text++;
    }
    if (length == 0 || length >= nameSize)
        return 0;
    name[length] = '\0';

    text += strspn(text, " \t");
    if (*text != '=')
        return 0;
    text++;
    text += strspn(text, " \t");

    if (*text == '"')
    {
        text++;
        while (*text != '\0' && *text != '"' && *text != '\n' && *text != '\r')
        {
            if (valueLength + 1 < valueSize)
                value[valueLength] = *text;
            valueLength++;
            text++;
        }
    }
    else
    {
        while (*text != '\0' && *text != ' ' && *text != '\t' && *text != '\n' && *text != '\r')
        {
            if (valueLength + 1 < valueSize)
                value[valueLength] = *text;
            valueLength++;
            text++;
        }
    }
    if (valueLength >= valueSize)
        return 0;
    value[valueLength] = '\0';
    return 1;
}

/* A line that is longer than the buffer: its rest is read and thrown away, so that it is not taken for another line. */
static void discardRestOfLine(FILE *in, const char *line)
{
    if (strchr(line, '\n') != NULL)
        return;
    int c;
    while ((c = fgetc(in)) != EOF && c != '\n')
        ;
}

static int isUserVariable(const char *name, int *number)
{
    char *end = NULL;
    long value;

    if (strncmp(name, "USER_", 5) != 0 || name[5] == '\0' || strspn(name + 5, "0123456789") != strlen(name + 5))
        return 0;
    errno = 0;
    value = strtol(name + 5, &end, 10);
    if (errno == ERANGE || value > INT_MAX)
        return 0;
    *number = (int)value;
    return 1;
}

/* 1 and the value if NAME is in the file; 0 if it is not; -1 if the file can not be read. */
static int optionValue(const char *path, const char *option, char *out, size_t size)
{
    FILE *in = fopen(path, "r");
    char line[LINE_LENGTH], name[NAME_LENGTH], value[VALUE_LENGTH];

    if (in == NULL)
        return -1;

    while (fgets(line, sizeof(line), in) != NULL)
    {
        discardRestOfLine(in, line);
        if (parseAssignment(line, name, sizeof(name), value, sizeof(value)) && strcmp(name, option) == 0)
        {
            snprintf(out, size, "%s", value);
            fclose(in);
            return 1;
        }
    }
    fclose(in);
    return 0;
}

/* 1: the file has USER_<number> = name (number in *number); 0: no; -1: the file can not be read. */
static int userIndexOf(const char *path, const char *name, int *number)
{
    FILE *in = fopen(path, "r");
    char line[LINE_LENGTH], key[NAME_LENGTH], value[VALUE_LENGTH];
    int found = 0;

    if (in == NULL)
        return -1;

    while (found == 0 && fgets(line, sizeof(line), in) != NULL)
    {
        int index;

        discardRestOfLine(in, line);
        if (parseAssignment(line, key, sizeof(key), value, sizeof(value)) && isUserVariable(key, &index) && strcmp(value, name) == 0)
        {
            *number = index;
            found = 1;
        }
    }
    fclose(in);
    return found;
}

/* The highest USER_n of the file plus one, 0 if there is none. -1 if the file can not be read. */
static int nextUserIndex(const char *path)
{
    FILE *in = fopen(path, "r");
    char line[LINE_LENGTH], key[NAME_LENGTH], value[VALUE_LENGTH];
    int highest = -1;

    if (in == NULL)
        return -1;

    while (fgets(line, sizeof(line), in) != NULL)
    {
        int index;

        discardRestOfLine(in, line);
        if (parseAssignment(line, key, sizeof(key), value, sizeof(value)) && isUserVariable(key, &index) && index > highest)
            highest = index;
    }
    fclose(in);
    return highest + 1;
}

static int readWholeFile(const char *path, char **text, size_t *size, struct stat *info)
{
    FILE *in;
    size_t got;

    if (stat(path, info) != 0)
    {
        fprintf(stderr, "uftpctl: %s: %s\n", path, strerror(errno));
        return 0;
    }
    if (!S_ISREG(info->st_mode))
    {
        fprintf(stderr, "uftpctl: %s is not a regular file\n", path);
        return 0;
    }
    in = fopen(path, "rb");
    if (in == NULL)
    {
        fprintf(stderr, "uftpctl: %s: %s\n", path, strerror(errno));
        return 0;
    }
    *size = (size_t)info->st_size;
    *text = (char *)malloc(*size + 1);
    if (*text == NULL)
    {
        fprintf(stderr, "uftpctl: no memory for %s\n", path);
        fclose(in);
        return 0;
    }
    got = fread(*text, 1, *size, in);
    fclose(in);
    if (got != *size)
    {
        fprintf(stderr, "uftpctl: can not read %s\n", path);
        free(*text);
        *text = NULL;
        return 0;
    }
    (*text)[*size] = '\0';
    return 1;
}

static int writeAll(int fd, const char *data, size_t length)
{
    while (length > 0)
    {
        ssize_t written = write(fd, data, length);

        if (written < 0)
        {
            if (errno == EINTR)
                continue;
            return -1;
        }
        data += written;
        length -= (size_t)written;
    }
    return 0;
}

/* A copy of the file before it is changed: .bak, or .bak.1 ... when it is taken. */
static int makeBackup(const char *path, const char *text, size_t size, const struct stat *info, char *backup, size_t backupSize)
{
    int fd = -1;

    for (int attempt = 0; attempt < 100 && fd < 0; attempt++)
    {
        if (attempt == 0)
            snprintf(backup, backupSize, "%s.bak", path);
        else
            snprintf(backup, backupSize, "%s.bak.%d", path, attempt);
        fd = open(backup, O_WRONLY | O_CREAT | O_EXCL, 0600);
        if (fd < 0 && errno != EEXIST)
        {
            fprintf(stderr, "uftpctl: can not make the copy %s: %s\n", backup, strerror(errno));
            return 0;
        }
    }
    if (fd < 0)
    {
        fprintf(stderr, "uftpctl: too many copies of %s (.bak.1 ... .bak.99): move them away\n", path);
        return 0;
    }
    if (writeAll(fd, text, size) != 0 || fchmod(fd, info->st_mode & 07777) != 0)
    {
        fprintf(stderr, "uftpctl: can not write %s: %s\n", backup, strerror(errno));
        close(fd);
        unlink(backup);
        return 0;
    }
    if (fchown(fd, info->st_uid, info->st_gid) != 0)
    {
        /* not allowed (not root): the copy keeps the user of the command */
    }
    close(fd);
    return 1;
}

/* The new text in a file aside, then renamed over the old one: a stopped command does not leave it half written. The copy of safety
   holds the text of before. */
static int saveFile(const char *path, const char *original, size_t originalSize, const char *text, size_t size, const struct stat *info)
{
    char backup[PATH_LENGTH + 16], real[PATH_MAX], temporary[PATH_MAX + 16];
    int fd;

    /* a link stays a link: the file it points to is the one that is replaced */
    if (realpath(path, real) == NULL)
    {
        fprintf(stderr, "uftpctl: %s: %s\n", path, strerror(errno));
        return 0;
    }

    if (makeBackup(path, original, originalSize, info, backup, sizeof(backup)) == 0)
        return 0;

    snprintf(temporary, sizeof(temporary), "%s.new", real);
    (void)unlink(temporary);
    fd = open(temporary, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (fd < 0 || writeAll(fd, text, size) != 0 || fchmod(fd, info->st_mode & 07777) != 0)
    {
        fprintf(stderr, "uftpctl: can not write %s: %s\n", temporary, strerror(errno));
        if (fd >= 0)
            close(fd);
        (void)unlink(temporary);
        return 0;
    }
    if (fchown(fd, info->st_uid, info->st_gid) != 0)
    {
        /* not allowed (not root): the file keeps the user of the command */
    }
    close(fd);
    if (rename(temporary, real) != 0)
    {
        fprintf(stderr, "uftpctl: can not replace %s: %s\n", path, strerror(errno));
        (void)unlink(temporary);
        return 0;
    }
    printf("The file before the change is %s\n", backup);
    return 1;
}

/* ---- prompts --------------------------------------------------------------------------------------------------------------------- */

/* One line from the terminal (or from the input), without its end of line. 1 = ok. */
static int promptLine(const char *prompt, char *buffer, size_t size)
{
    size_t length;

    fputs(prompt, stderr);
    fflush(stderr);
    if (fgets(buffer, (int)size, stdin) == NULL)
    {
        fprintf(stderr, "\nuftpctl: no answer\n");
        return 0;
    }
    length = strlen(buffer);
    if (length > 0 && buffer[length - 1] != '\n' && length == size - 1)
    {
        fprintf(stderr, "uftpctl: the answer is too long\n");
        return 0;
    }
    buffer[strcspn(buffer, "\r\n")] = '\0';
    return 1;
}

/* A password: never shown on a terminal, never on the command line. Asked twice on a terminal. */
static int readSecret(const char *prompt, char *buffer, size_t size)
{
    struct termios original, silent;
    int isTerminal = isatty(STDIN_FILENO);

    if (isTerminal)
    {
        fputs(prompt, stderr);
        fflush(stderr);
        tcgetattr(STDIN_FILENO, &original);
        silent = original;
        silent.c_lflag &= ~(tcflag_t)ECHO;
        tcsetattr(STDIN_FILENO, TCSAFLUSH, &silent);
    }

    if (fgets(buffer, (int)size, stdin) == NULL)
    {
        if (isTerminal)
        {
            tcsetattr(STDIN_FILENO, TCSAFLUSH, &original);
            fputc('\n', stderr);
        }
        fprintf(stderr, "uftpctl: no password\n");
        return 0;
    }
    if (isTerminal)
    {
        tcsetattr(STDIN_FILENO, TCSAFLUSH, &original);
        fputc('\n', stderr);
    }

    if (strchr(buffer, '\n') == NULL && strlen(buffer) == size - 1)
    {
        fprintf(stderr, "uftpctl: the password is too long (at most %d characters)\n", (int)size - 2);
        return 0;
    }
    buffer[strcspn(buffer, "\r\n")] = '\0';
    return 1;
}

/* A value with a default: an empty answer keeps it. */
static int promptDefault(const char *prompt, const char *def, char *out, size_t size)
{
    char text[LINE_LENGTH];

    if (def != NULL && def[0] != '\0')
    {
        char title[256];
        snprintf(title, sizeof(title), "%s [%s]: ", prompt, def);
        if (promptLine(title, text, sizeof(text)) == 0)
            return 0;
    }
    else
    {
        char title[256];
        snprintf(title, sizeof(title), "%s []: ", prompt);
        if (promptLine(title, text, sizeof(text)) == 0)
            return 0;
    }
    snprintf(out, size, "%.*s", (int)(size > 0 ? size - 1 : 0), text[0] == '\0' ? (def != NULL ? def : "") : text);
    return 1;
}

static int passwordHashMake(const char *password, int iterations, char *out, size_t size)
{
#ifdef OPENSSL_ENABLED
    unsigned char salt[PASSWORD_SALT_BYTES], derived[PASSWORD_HASH_BYTES];
    char saltText[PASSWORD_SALT_BYTES * 2], hashText[PASSWORD_HASH_BYTES * 2];

    if (size < PASSWORD_HASH_BUFFER_SIZE || iterations < 1 || iterations > PASSWORD_HASH_MAX_ITERATIONS)
        return 0;
    if (RAND_bytes(salt, sizeof(salt)) != 1 ||
        PKCS5_PBKDF2_HMAC(password, (int)strlen(password), salt, sizeof(salt), iterations,
                          EVP_sha256(), sizeof(derived), derived) != 1)
        return 0;

    EVP_EncodeBlock((unsigned char *)saltText, salt, sizeof(salt));
    EVP_EncodeBlock((unsigned char *)hashText, derived, sizeof(derived));
    OPENSSL_cleanse(derived, sizeof(derived));

    for (char *text = saltText; *text != '\0'; text++)
        if (*text == '+') *text = '.';
    for (char *text = hashText; *text != '\0'; text++)
        if (*text == '+') *text = '.';
    saltText[PASSWORD_SALT_CHARS] = '\0';
    hashText[PASSWORD_HASH_CHARS] = '\0';

    snprintf(out, size, "%s%d$%s$%s", PASSWORD_HASH_PREFIX, iterations, saltText, hashText);
    return 1;
#else
    (void)password;
    (void)iterations;
    (void)out;
    (void)size;
    return 0;
#endif
}

/* ---- values of the user ---------------------------------------------------------------------------------------------------------- */

static int usernameIsValid(const char *name)
{
    if (name[0] == '\0' || strlen(name) >= 900)
        return 0;
    return strpbrk(name, " \t\r\n=\"#") == NULL;
}

static int homeIsValid(const char *home)
{
    if (home[0] == '\0' || strlen(home) >= 900)
        return 0;
    return strpbrk(home, "\r\n\"") == NULL;
}

static int permissionsAreValid(const char *text)
{
    static const char *const names[] = {"list", "download", "upload", "overwrite", "delete", "rename", "mkdir", "chmod", "run", "all", "none"};
    size_t i = 0;

    if (text[0] == '\0')
        return 0;
    while (text[i] != '\0')
    {
        char name[24];
        size_t length = 0;
        int known = 0;

        while (text[i] == ',' || text[i] == ' ' || text[i] == '\t')
            i++;
        if (text[i] == '\0')
            break;
        while (text[i] != '\0' && text[i] != ',' && text[i] != ' ' && text[i] != '\t')
        {
            if (length + 1 < sizeof(name))
                name[length] = (char)((text[i] >= 'A' && text[i] <= 'Z') ? text[i] + ('a' - 'A') : text[i]);
            length++;
            i++;
        }
        name[length < sizeof(name) ? length : sizeof(name) - 1] = '\0';
        for (size_t n = 0; n < sizeof(names) / sizeof(names[0]); n++)
        {
            if (length < sizeof(name) && strcmp(name, names[n]) == 0)
                known = 1;
        }
        if (known == 0)
            return 0;
    }
    return 1;
}

static int numberIsValid(const char *text, long long maximum)
{
    char *end = NULL;
    long long value;

    if (text[0] == '\0')
        return 0;
    errno = 0;
    value = strtoll(text, &end, 10);
    return *end == '\0' && errno != ERANGE && value >= 0 && value <= maximum;
}

static int umaskIsValid(const char *text)
{
    char *end = NULL;
    long mask;

    if (text[0] < '0' || text[0] > '7')
        return 0;
    mask = strtol(text, &end, 8);
    return *end == '\0' && mask >= 0 && mask <= 077 && (mask & 0700) == 0;
}

static int askedBoolean(const char *prompt, char *out, size_t size, int *value)
{
    if (promptDefault(prompt, "false", out, size) == 0)
        return 0;
    if (strcasecmp(out, "true") == 0)
        *value = 1;
    else if (strcasecmp(out, "false") == 0)
        *value = 0;
    else
    {
        fprintf(stderr, "uftpctl: the answer must be true or false, not \"%s\"\n", out);
        return 0;
    }
    return 1;
}

/* A value that will be a line of the configuration: no end of line, not too long. */
static int valueFitsTheFile(const char *value, size_t size)
{
    return strlen(value) < size - 16 && strpbrk(value, "\r\n") == NULL;
}

/* A value of the configuration: quoted when it has spaces. */
static const char *quotedValue(const char *value, char *buffer, size_t size)
{
    if (strpbrk(value, " \t") != NULL)
        snprintf(buffer, size, "\"%s\"", value);
    else
        snprintf(buffer, size, "%s", value);
    return buffer;
}

/* ---- adduser --------------------------------------------------------------------------------------------------------------------- */

static int addUserCommand(const char *configuration, const char *forcedFile, int iterations)
{
    char config[PATH_LENGTH], target[PATH_LENGTH], usersFile[PATH_LENGTH] = "";
    char name[NAME_LENGTH], home[VALUE_LENGTH], password[SECRET_LENGTH], repeated[SECRET_LENGTH], hash[PASSWORD_HASH_BUFFER_SIZE];
    char ownerUser[NAME_LENGTH] = "", ownerGroup[NAME_LENGTH] = "", permissions[VALUE_LENGTH] = "", allowFrom[VALUE_LENGTH] = "";
    char denyFrom[VALUE_LENGTH] = "", text[VALUE_LENGTH];
    char *content = NULL, *updated = NULL;
    struct stat info;
    size_t size = 0, updatedSize, blockSize = 0;
    int number, readOnly = 0, next;

    if (configuration == NULL && access(DEFAULT_CONFIGURATION_FILENAME, F_OK) != 0 && access(LOCAL_CONFIGURATION_FILENAME, F_OK) != 0)
    {
        fprintf(stderr, "uftpctl: no configuration file (%s or %s): use --config PATH\n", LOCAL_CONFIGURATION_FILENAME, DEFAULT_CONFIGURATION_FILENAME);
        return 1;
    }
    snprintf(config, sizeof(config), "%s", chosenConfiguration(configuration));

    if (forcedFile != NULL)
        snprintf(target, sizeof(target), "%s", forcedFile);
    else
    {
        int found = optionValue(config, "USERS_FILE", usersFile, sizeof(usersFile));

        if (found < 0)
        {
            fprintf(stderr, "uftpctl: can not read the configuration file %s: %s\n", config, strerror(errno));
            return 1;
        }
        snprintf(target, sizeof(target), "%s", found == 1 && usersFile[0] != '\0' ? usersFile : config);
    }

    if (access(target, F_OK) != 0)
    {
        fprintf(stderr, "uftpctl: %s does not exist%s\n", target, strcmp(target, config) == 0 ? "" : ": USERS_FILE is not created by this command");
        return 1;
    }
    if (access(target, W_OK) != 0)
    {
        fprintf(stderr, "uftpctl: %s can not be written: %s\n", target, strerror(errno));
        return 1;
    }
    if (readWholeFile(target, &content, &size, &info) == 0)
        return 1;

    if (promptLine("Username: ", name, sizeof(name)) == 0 || usernameIsValid(name) == 0)
    {
        fprintf(stderr, "uftpctl: the name must not be empty and must not have spaces, quotes, # or =\n");
        free(content);
        return 1;
    }
    if (userIndexOf(target, name, &number) == 1 || (strcmp(target, config) != 0 && userIndexOf(config, name, &number) == 1))
    {
        fprintf(stderr, "uftpctl: the user \"%s\" is already in the configuration (USER_%d)\n", name, number);
        free(content);
        return 1;
    }
    if (readSecret("Password: ", password, sizeof(password)) == 0 || password[0] == '\0')
    {
        fprintf(stderr, "uftpctl: the password is empty\n");
        free(content);
        return 1;
    }
    if (isatty(STDIN_FILENO) &&
        (readSecret("Repeat the password: ", repeated, sizeof(repeated)) == 0 || strcmp(password, repeated) != 0))
    {
        fprintf(stderr, "uftpctl: the two passwords are not the same\n");
        free(content);
        return 1;
    }
    if (passwordHashMake(password, iterations, hash, sizeof(hash)) == 0)
    {
        fprintf(stderr, "uftpctl: the hash can not be made (adduser needs a build of uftpctl with OpenSSL)\n");
        free(content);
        return 1;
    }
    if (promptLine("Home directory: ", home, sizeof(home)) == 0 || homeIsValid(home) == 0)
    {
        fprintf(stderr, "uftpctl: the home must not be empty and must not have an end of line or a quote\n");
        free(content);
        return 1;
    }

    if (promptDefault("Owner user (USER_NAME_OWNER_n)", "", ownerUser, sizeof(ownerUser)) == 0)
    {
        free(content);
        return 1;
    }
    if (ownerUser[0] != '\0' && (promptDefault("Owner group (GROUP_NAME_OWNER_n)", "", ownerGroup, sizeof(ownerGroup)) == 0))
    {
        free(content);
        return 1;
    }
    if ((ownerUser[0] == '\0') != (ownerGroup[0] == '\0'))
    {
        fprintf(stderr, "uftpctl: USER_NAME_OWNER_n and GROUP_NAME_OWNER_n go together\n");
        free(content);
        return 1;
    }
    if (askedBoolean("Read-only (READ_ONLY_n)", text, sizeof(text), &readOnly) == 0)
    {
        free(content);
        return 1;
    }
    if (readOnly == 0)
    {
        if (promptDefault("Permissions (PERMISSIONS_n)", "all", permissions, sizeof(permissions)) == 0)
        {
            free(content);
            return 1;
        }
        if (permissionsAreValid(permissions) == 0)
        {
            fprintf(stderr, "uftpctl: the permissions must be a list of list, download, upload, overwrite, delete, rename, mkdir, chmod, run, all or none\n");
            free(content);
            return 1;
        }
    }
    if (promptDefault("Allowed addresses (ALLOW_FROM_n)", "", allowFrom, sizeof(allowFrom)) == 0 ||
        promptDefault("Denied addresses (DENY_FROM_n)", "", denyFrom, sizeof(denyFrom)) == 0)
    {
        free(content);
        return 1;
    }
    if (!valueFitsTheFile(allowFrom, sizeof(allowFrom)) || !valueFitsTheFile(denyFrom, sizeof(denyFrom)))
    {
        fprintf(stderr, "uftpctl: an address list is too long or has an end of line\n");
        free(content);
        return 1;
    }
    if (ownerUser[0] != '\0' && (usernameIsValid(ownerUser) == 0 || usernameIsValid(ownerGroup) == 0))
    {
        fprintf(stderr, "uftpctl: the owner user and group must not have spaces, quotes, # or =\n");
        free(content);
        return 1;
    }

    char maximumConnections[64] = "", speedDownload[64] = "", speedUpload[64] = "", umask[64] = "";
    if (promptDefault("Max connections (MAX_CONNECTION_PER_ACCOUNT_n)", "", maximumConnections, sizeof(maximumConnections)) == 0 ||
        promptDefault("Max download KB/s (MAX_DOWNLOAD_SPEED_n)", "", speedDownload, sizeof(speedDownload)) == 0 ||
        promptDefault("Max upload KB/s (MAX_UPLOAD_SPEED_n)", "", speedUpload, sizeof(speedUpload)) == 0 ||
        promptDefault("Umask (UMASK_n, octal)", "", umask, sizeof(umask)) == 0)
    {
        free(content);
        return 1;
    }
    if ((maximumConnections[0] != '\0' && numberIsValid(maximumConnections, INT_MAX) == 0) ||
        (speedDownload[0] != '\0' && numberIsValid(speedDownload, 100000000) == 0) ||
        (speedUpload[0] != '\0' && numberIsValid(speedUpload, 100000000) == 0) ||
        (umask[0] != '\0' && umaskIsValid(umask) == 0))
    {
        fprintf(stderr, "uftpctl: a limit is not valid (whole numbers 0 or more; the umask is octal from 000 to 077)\n");
        free(content);
        return 1;
    }

    next = nextUserIndex(target);
    if (next < 0)
    {
        free(content);
        return 1;
    }
    if (next > INT_MAX - 1)
    {
        fprintf(stderr, "uftpctl: no number is left for the new user\n");
        free(content);
        return 1;
    }

    /* the block, with the options that were given */
    char block[16 * VALUE_LENGTH], homeValue[VALUE_LENGTH + 2], permissionsValue[VALUE_LENGTH + 2];
    char allowValue[VALUE_LENGTH + 2], denyValue[VALUE_LENGTH + 2];
    block[0] = '\0';
    blockSize += (size_t)snprintf(block + blockSize, sizeof(block) - blockSize, "USER_%d = %s\nPASSWORD_%d = %s\nHOME_%d = %s\n",
                                  next, name, next, hash, next, quotedValue(home, homeValue, sizeof(homeValue)));
    if (ownerUser[0] != '\0')
        blockSize += (size_t)snprintf(block + blockSize, sizeof(block) - blockSize, "USER_NAME_OWNER_%d = %s\nGROUP_NAME_OWNER_%d = %s\n",
                                      next, ownerUser, next, ownerGroup);
    if (readOnly == 1)
        blockSize += (size_t)snprintf(block + blockSize, sizeof(block) - blockSize, "READ_ONLY_%d = true\n", next);
    else if (permissions[0] != '\0' && strcasecmp(permissions, "all") != 0)
        blockSize += (size_t)snprintf(block + blockSize, sizeof(block) - blockSize, "PERMISSIONS_%d = %s\n", next,
                                      quotedValue(permissions, permissionsValue, sizeof(permissionsValue)));
    if (allowFrom[0] != '\0')
        blockSize += (size_t)snprintf(block + blockSize, sizeof(block) - blockSize, "ALLOW_FROM_%d = %s\n", next,
                                      quotedValue(allowFrom, allowValue, sizeof(allowValue)));
    if (denyFrom[0] != '\0')
        blockSize += (size_t)snprintf(block + blockSize, sizeof(block) - blockSize, "DENY_FROM_%d = %s\n", next,
                                      quotedValue(denyFrom, denyValue, sizeof(denyValue)));
    if (maximumConnections[0] != '\0')
        blockSize += (size_t)snprintf(block + blockSize, sizeof(block) - blockSize, "MAX_CONNECTION_PER_ACCOUNT_%d = %s\n", next, maximumConnections);
    if (speedDownload[0] != '\0')
        blockSize += (size_t)snprintf(block + blockSize, sizeof(block) - blockSize, "MAX_DOWNLOAD_SPEED_%d = %s\n", next, speedDownload);
    if (speedUpload[0] != '\0')
        blockSize += (size_t)snprintf(block + blockSize, sizeof(block) - blockSize, "MAX_UPLOAD_SPEED_%d = %s\n", next, speedUpload);
    if (umask[0] != '\0')
        blockSize += (size_t)snprintf(block + blockSize, sizeof(block) - blockSize, "UMASK_%d = %s\n", next, umask);

    updated = (char *)malloc(size + blockSize + 3);
    if (updated == NULL)
    {
        fprintf(stderr, "uftpctl: no memory for the new file\n");
        free(content);
        return 1;
    }
    memcpy(updated, content, size);
    updatedSize = size;
    if (updatedSize > 0 && updated[updatedSize - 1] != '\n')
        updated[updatedSize++] = '\n';
    if (updatedSize > 0 && (updatedSize < 2 || updated[updatedSize - 2] != '\n'))
        updated[updatedSize++] = '\n';
    memcpy(updated + updatedSize, block, blockSize);
    updatedSize += blockSize;

    if (saveFile(target, content, size, updated, updatedSize, &info) == 0)
    {
        free(updated);
        free(content);
        return 1;
    }
    free(updated);
    free(content);

    if (access(home, F_OK) != 0)
        fprintf(stderr, "uftpctl: warning: %s does not exist: make it before the user logs in\n", home);
    printf("User \"%s\" added as USER_%d (password hashed). Check it with: uFTP --check %s\n", name, next, config);
    return 0;
}

/* ---- passwd ---------------------------------------------------------------------------------------------------------------------- */

/* The text of the file with the value of `variable` replaced: the rest stays. */
static char *replaceValue(const char *text, size_t size, const char *variable, const char *value, size_t *newSize)
{
    const char *position = text;
    char *out = (char *)malloc(size + strlen(value) + 32);
    size_t used = 0;

    if (out == NULL)
        return NULL;

    while (size - (size_t)(position - text) > 0)
    {
        const char *lineEnd = memchr(position, '\n', size - (size_t)(position - text));
        size_t lineLength = lineEnd != NULL ? (size_t)(lineEnd - position) + 1 : size - (size_t)(position - text);
        char line[LINE_LENGTH];

        if (lineLength < sizeof(line))
        {
            char name[NAME_LENGTH], oldValue[VALUE_LENGTH];

            memcpy(line, position, lineLength);
            line[lineLength] = '\0';
            if (parseAssignment(line, name, sizeof(name), oldValue, sizeof(oldValue)) && strcmp(name, variable) == 0)
            {
                used += (size_t)snprintf(out + used, size + strlen(value) + 32 - used, "%s = %s\n", variable, value);
                position += lineLength;
                continue;
            }
        }
        memcpy(out + used, position, lineLength);
        used += lineLength;
        position += lineLength;
    }
    out[used] = '\0';
    *newSize = used;
    return out;
}

static int passwdCommand(const char *configuration, const char *forcedFile, const char *givenName, int iterations)
{
    char config[PATH_LENGTH], usersFile[PATH_LENGTH] = "", target[PATH_LENGTH];
    char name[NAME_LENGTH], password[SECRET_LENGTH], repeated[SECRET_LENGTH], hash[PASSWORD_HASH_BUFFER_SIZE];
    char *content = NULL, *updated = NULL;
    struct stat info;
    size_t size = 0, updatedSize = 0;
    int number = -1, inMain, inUsers;

    if (configuration == NULL && access(DEFAULT_CONFIGURATION_FILENAME, F_OK) != 0 && access(LOCAL_CONFIGURATION_FILENAME, F_OK) != 0)
    {
        fprintf(stderr, "uftpctl: no configuration file (%s or %s): use --config PATH\n", LOCAL_CONFIGURATION_FILENAME, DEFAULT_CONFIGURATION_FILENAME);
        return 1;
    }
    snprintf(config, sizeof(config), "%s", chosenConfiguration(configuration));

    if (givenName != NULL)
    {
        if (strlen(givenName) >= sizeof(name) || usernameIsValid(givenName) == 0)
        {
            fprintf(stderr, "uftpctl: the name is not valid\n");
            return 1;
        }
        snprintf(name, sizeof(name), "%s", givenName);
    }
    else if (promptLine("Username: ", name, sizeof(name)) == 0 || usernameIsValid(name) == 0)
    {
        fprintf(stderr, "uftpctl: the name is not valid\n");
        return 1;
    }

    if (forcedFile != NULL)
    {
        snprintf(target, sizeof(target), "%s", forcedFile);
        if (userIndexOf(target, name, &number) != 1)
        {
            fprintf(stderr, "uftpctl: the user \"%s\" is not in %s\n", name, target);
            return 1;
        }
    }
    else
    {
        if (optionValue(config, "USERS_FILE", usersFile, sizeof(usersFile)) < 0)
        {
            fprintf(stderr, "uftpctl: can not read the configuration file %s: %s\n", config, strerror(errno));
            return 1;
        }
        inMain = userIndexOf(config, name, &number);
        inUsers = usersFile[0] != '\0' ? userIndexOf(usersFile, name, &number) : 0;
        if (inMain == 1 && inUsers == 1)
        {
            fprintf(stderr, "uftpctl: the user \"%s\" is defined twice (%s and %s): correct the configuration first\n", name, config, usersFile);
            return 1;
        }
        if (inMain == 1)
            snprintf(target, sizeof(target), "%s", config);
        else if (inUsers == 1)
            snprintf(target, sizeof(target), "%s", usersFile);
        else
        {
            fprintf(stderr, "uftpctl: the user \"%s\" is not in %s%s%s\n", name, config,
                    usersFile[0] != '\0' ? " or in " : "", usersFile[0] != '\0' ? usersFile : "");
            return 1;
        }
    }

    if (access(target, W_OK) != 0)
    {
        fprintf(stderr, "uftpctl: %s can not be written: %s\n", target, strerror(errno));
        return 1;
    }
    if (readWholeFile(target, &content, &size, &info) == 0)
        return 1;

    char variable[NAME_LENGTH];
    snprintf(variable, sizeof(variable), "PASSWORD_%d", number);
    {
        char line[LINE_LENGTH], key[NAME_LENGTH], value[VALUE_LENGTH];
        FILE *in = fopen(target, "r");
        int found = 0;

        while (in != NULL && found == 0 && fgets(line, sizeof(line), in) != NULL)
        {
            discardRestOfLine(in, line);
            if (parseAssignment(line, key, sizeof(key), value, sizeof(value)) && strcmp(key, variable) == 0)
                found = 1;
        }
        if (in != NULL)
            fclose(in);
        if (found == 0)
        {
            fprintf(stderr, "uftpctl: %s has no %s for \"%s\": correct the configuration first\n", target, variable, name);
            free(content);
            return 1;
        }
    }

    if (readSecret("New password: ", password, sizeof(password)) == 0 || password[0] == '\0')
    {
        fprintf(stderr, "uftpctl: the password is empty\n");
        free(content);
        return 1;
    }
    if (isatty(STDIN_FILENO) &&
        (readSecret("Repeat the new password: ", repeated, sizeof(repeated)) == 0 || strcmp(password, repeated) != 0))
    {
        fprintf(stderr, "uftpctl: the two passwords are not the same\n");
        free(content);
        return 1;
    }
    if (passwordHashMake(password, iterations, hash, sizeof(hash)) == 0)
    {
        fprintf(stderr, "uftpctl: the hash can not be made (passwd needs a build of uftpctl with OpenSSL)\n");
        free(content);
        return 1;
    }

    updated = replaceValue(content, size, variable, hash, &updatedSize);
    if (updated == NULL || saveFile(target, content, size, updated, updatedSize, &info) == 0)
    {
        free(updated);
        free(content);
        return 1;
    }
    free(updated);
    free(content);
    printf("The password of \"%s\" (USER_%d) in %s was changed. Check it with: uFTP --check %s\n", name, number, target, config);
    return 0;
}

/* ---- the commands of a server that is running ------------------------------------------------------------------------------------ */

/* CONTROL_SOCKET of the file. 1 = found. */
static int socketOfTheConfiguration(const char *file, char *path, size_t size)
{
    return optionValue(file, "CONTROL_SOCKET", path, size) == 1 && path[0] != '\0';
}

static int controlCommand(const char *socketPath, const char *configuration, const char *command, const char *argument)
{
    struct sockaddr_un address;
    struct timeval limit = {20, 0};
    char path[PATH_LENGTH] = "", request[256], answer[4096];
    int fd, first = 1, status = 0;
    ssize_t got;

    if (strlen(command) + (argument != NULL ? strlen(argument) + 1 : 0) + 2 > sizeof(request))
        return 2;
    snprintf(request, sizeof(request), "%s%s%s\n", command, argument != NULL ? " " : "", argument != NULL ? argument : "");

    if (socketPath[0] != '\0')
        snprintf(path, sizeof(path), "%s", socketPath);
    else if (!(configuration != NULL ? socketOfTheConfiguration(configuration, path, sizeof(path)) :
                 (access(LOCAL_CONFIGURATION_FILENAME, F_OK) == 0 ? socketOfTheConfiguration(LOCAL_CONFIGURATION_FILENAME, path, sizeof(path)) :
                  socketOfTheConfiguration(DEFAULT_CONFIGURATION_FILENAME, path, sizeof(path)))))
    {
        fprintf(stderr, "uftpctl: no CONTROL_SOCKET in the configuration, or it can not be read (use --socket PATH)\n");
        return 2;
    }

    memset(&address, 0, sizeof(address));
    address.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof(address.sun_path))
    {
        fprintf(stderr, "uftpctl: the path of the socket is too long\n");
        return 2;
    }
    strcpy(address.sun_path, path);

    fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0 || connect(fd, (struct sockaddr *)&address, sizeof(address)) != 0)
    {
        fprintf(stderr, "uftpctl: %s: %s (is the server running?)\n", path, strerror(errno));
        return 1;
    }
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof(limit));

    if (send(fd, request, strlen(request), MSG_NOSIGNAL) != (ssize_t)strlen(request))
    {
        fprintf(stderr, "uftpctl: %s: %s\n", path, strerror(errno));
        return 1;
    }

    while ((got = recv(fd, answer, sizeof(answer), 0)) > 0)
    {
        if (first)
            status = (got >= 5 && strncmp(answer, "ERROR", 5) == 0) ? 1 : 0;
        first = 0;
        fwrite(answer, 1, (size_t)got, status ? stderr : stdout);
    }
    close(fd);

    if (first)
    {
        fprintf(stderr, "uftpctl: no answer\n");
        return 1;
    }
    return status;
}

int main(int argc, char **argv)
{
    const char *configuration = NULL, *file = NULL, *command = NULL, *argument = NULL;
    char socketPath[PATH_LENGTH] = "";
    int iterations = PASSWORD_HASH_DEFAULT_ITERATIONS, iterationsGiven = 0;

    for (int at = 1; at < argc; at++)
    {
        if (strcmp(argv[at], "--help") == 0 || strcmp(argv[at], "-h") == 0)
        {
            usage(stdout, argv[0]);
            return 0;
        }
        else if (strcmp(argv[at], "--socket") == 0 && at + 1 < argc)
            snprintf(socketPath, sizeof(socketPath), "%s", argv[++at]);
        else if (strcmp(argv[at], "--config") == 0 && at + 1 < argc)
            configuration = argv[++at];
        else if (strcmp(argv[at], "--file") == 0 && at + 1 < argc)
            file = argv[++at];
        else if (strcmp(argv[at], "--iterations") == 0 && at + 1 < argc)
        {
            char *end = NULL;
            long value;

            at++;
            errno = 0;
            value = strtol(argv[at], &end, 10);
            if (argv[at][0] == '\0' || *end != '\0' || errno == ERANGE || value < 1 || value > PASSWORD_HASH_MAX_ITERATIONS)
            {
                fprintf(stderr, "uftpctl: the iterations must be a number from 1 to %d\n", PASSWORD_HASH_MAX_ITERATIONS);
                return 2;
            }
            iterations = (int)value;
            iterationsGiven = 1;
        }
        else if (argv[at][0] == '-')
        {
            usage(stderr, argv[0]);
            return 2;
        }
        else if (command == NULL)
            command = argv[at];
        else if (argument == NULL)
            argument = argv[at];
        else
        {
            usage(stderr, argv[0]);
            return 2;
        }
    }

    if (command == NULL)
    {
        usage(stderr, argv[0]);
        return 2;
    }
    if (strcmp(command, "adduser") == 0)
        return addUserCommand(configuration, file, iterations);
    if (strcmp(command, "passwd") == 0)
        return passwdCommand(configuration, file, argument, iterations);

    if (file != NULL || iterationsGiven || strpbrk(command, " \n") != NULL || (argument != NULL && strpbrk(argument, "\n") != NULL))
    {
        /* --file is only for adduser and passwd */
        usage(stderr, argv[0]);
        return 2;
    }

    return controlCommand(socketPath, configuration, command, argument);
}
