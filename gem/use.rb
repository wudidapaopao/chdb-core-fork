require 'chdb'
require 'tmpdir'
puts RUBY_DESCRIPTION, $LOADED_FEATURES.grep(/chdb/)
db = ChDB::Database.new(':memory:', results_as_hash: true)
p db.execute('SELECT version() AS v, sum(number) AS s FROM numbers(1000)')
db.close
Dir.mktmpdir('chdb mit Leerzeichen é') do |dir|
  db = ChDB::Database.new(File.join(dir, 'db'), results_as_hash: true)
  db.execute('CREATE TABLE t (a Int64) ENGINE = MergeTree ORDER BY a')
  db.execute('INSERT INTO t VALUES (1), (2)')
  p db.execute('SELECT sum(a) AS s FROM t')
  db.close
end

# A URI with parameters, which needed CGI.parse.
Dir.mktmpdir do |dir|
  db = ChDB::Database.new("file:#{dir}/uri.db?results_as_hash=true")
  p db.execute('SELECT 1 AS n')
  db.close
end
puts "#{RUBY_DESCRIPTION}: URI ok"
