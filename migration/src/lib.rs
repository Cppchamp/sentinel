pub use sea_orm_migration::prelude::*;

mod m20250909_133329_add_locks_table;

pub struct Migrator;

#[async_trait::async_trait]
impl MigratorTrait for Migrator {
    fn migrations() -> Vec<Box<dyn MigrationTrait>> {
        vec![
            Box::new(m20250909_133329_add_locks_table::Migration),
        ]
    }
}
