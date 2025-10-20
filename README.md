# Sentinel

Sentinel is a server service written in Rust that provides access control for files and directories in Windows, allowing locking and unlocking of file system objects without the need to switch user profiles.  
The goal of the project is to provide a secure and convenient mechanism for restricting access in shared environments, without requiring constant administrator intervention.

## Installation and Startup

### Build
```powershell
cargo build --release  
```
This will create an executable file `sentinel.exe` in `target/release/`.

> It is recommended to move the file to a directory accessible only to administrators, for example:  
> `C:\Program Files\Sentinel\`

### Register the Service
```powershell
sc create sentinel binPath= "C:\Program Files\Sentinel\sentinel.exe" start= auto DisplayName= "Sentinel File Access Control"
```

### Start the Service
```powershell
sc start sentinel
```

Optionally, the service can be stopped and deleted:
```powershell
# stop  
sc stop sentinel  
# delete  
sc delete sentinel
```

### Database Configuration
Configure the database connection via the environment variable `DATABASE_URL`.  
This can be done in the system registry:  
```Computer\HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\sentinel```

Add a new string value named `Environment` with content:  
`DATABASE_URL=<database_url>`

> Example database address: `postgres://user:password@localhost/sentinel_db`

After successful configuration, the service will be available at `\\.\pipe\sentinel` and will accept requests for file system access control.

## Request Format

#### Lock
Locks a file or directory, saving the original permissions and setting a password for unlocking.
```json
{
   "Request": {
      "Lock": {
         "path": "C:\\Users\\Public\\example.txt",
         "password": "secret123"
      }
   }
}
```

#### Unlock
Restores access to a previously locked file using the specified password.
```json
{
   "Request": {
      "Unlock": {
         "path": "C:\\Users\\Public\\example.txt",
         "password": "secret123"
      }
   }
}
```

#### Ping
Checks whether the service is active and responding.
```json
{
   "Request": "Ping"
}
```

#### End
Closes the current connection between the client and the server.
```json
{
  "Request": "End"
}
```

## Response Format

#### Pong
Response to the `Ping` request, used to verify connection status.
```json
{
  "Pong" : null
}
```

#### Status
Used to indicate success or failure.
```json
{
   "Status": {
      "error": 0,
      "message": "OK"
   }
}
```

- If `error` is **0**, the operation succeeded.
- If `error` is **non-zero**, an error occurred. The `message` field contains a textual description of the issue.

Example of a failed operation:
```json
{
   "Status": {
      "error": -8,
      "message": "Bad password"
   }
}
```
